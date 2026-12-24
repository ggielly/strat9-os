use bootloader_tests::{
    boot_plan::{DirectMapPlan, GIB, INITIAL_ALLOCATION_LIMIT, MAX_DIRECT_MAP},
    elf::{parse_elf64, Elf64Info, Segment, KERNEL_VIRT_BASE, MAX_KERNEL_IMAGE_SIZE},
    host_cache_flags,
    memory_map::{page_allocation_size, MemoryMapBuilder, PhysicalRange, PAGE_SIZE},
    module_name::ModuleFileName,
    page_tables::{
        build_page_tables, overlaps, page_range, MappingPlan, ENVIRONMENT_BASE, FRAMEBUFFER_BASE,
        HHDM_OFFSET,
    },
    PageFrameCursor,
};
use strat9_abi::boot::{MemoryKind, MemoryRegion};
use strat9_elf_core::{
    ProgramHeader, EM_X86_64, ET_DYN, ET_EXEC, EV_CURRENT, PF_MASK, PF_R, PF_W, PF_X,
    PROGRAM_HEADER_SIZE, PT_DYNAMIC, PT_INTERP, PT_LOAD, PT_NOTE, PT_TLS,
};

const PT_SHLIB: u32 = 5;
const UC: u64 = (1 << 3) | (1 << 4);
const KERNEL_PHYS: u64 = 0x10_0000;

fn range(base: u64, size: u64) -> PhysicalRange {
    PhysicalRange { base, size }
}

fn region(base: u64, size: u64, kind: MemoryKind) -> MemoryRegion {
    MemoryRegion { base, size, kind }
}

fn assert_region(actual: MemoryRegion, base: u64, size: u64, kind: MemoryKind) {
    assert_eq!((actual.base, actual.size, actual.kind), (base, size, kind));
}

fn assert_regions(actual: &[MemoryRegion], expected: &[MemoryRegion]) {
    assert_eq!(actual.len(), expected.len());
    for (actual, expected) in actual.iter().zip(expected) {
        assert_region(*actual, expected.base, expected.size, expected.kind);
    }
}

fn empty_output<const N: usize>() -> [MemoryRegion; N] {
    [region(0, 0, MemoryKind::Null); N]
}

macro_rules! range_end_cases {
    ($($name:ident: $base:expr, $size:expr => $expected:expr);* $(;)?) => {
        $(
            #[test]
            fn $name() {
                assert_eq!(range($base, $size).end(), $expected);
            }
        )*
    };
}

macro_rules! allocation_cases {
    ($($name:ident: $size:expr => $expected:expr);* $(;)?) => {
        $(
            #[test]
            fn $name() {
                assert_eq!(page_allocation_size($size), $expected);
            }
        )*
    };
}

macro_rules! cursor_rejections {
    ($($name:ident: $base:expr, $size:expr);* $(;)?) => {
        $(
            #[test]
            fn $name() {
                assert!(PageFrameCursor::new(range($base, $size)).is_err());
            }
        )*
    };
}

macro_rules! reservation_rejections {
    ($($name:ident: $reservations:expr);* $(;)?) => {
        $(
            #[test]
            fn $name() {
                let reservations = $reservations;
                let mut output = empty_output::<4>();
                assert!(MemoryMapBuilder::new(&mut output, &reservations).is_err());
            }
        )*
    };
}

range_end_cases! {
    physical_range_end_empty: 0, 0 => Ok(0);
    physical_range_end_one_page: 0x1000, PAGE_SIZE => Ok(0x2000);
    physical_range_end_adjacent_boundary: 0x2000, PAGE_SIZE => Ok(0x3000);
    physical_range_end_largest_valid: 0, u64::MAX => Ok(u64::MAX);
    physical_range_end_max_base_empty: u64::MAX, 0 => Ok(u64::MAX);
    physical_range_end_max_base_one: u64::MAX, 1 => Err("physical range overflow");
    physical_range_end_max_base_max_size: u64::MAX, u64::MAX => Err("physical range overflow");
}

#[test]
fn physical_range_default_is_empty() {
    assert_eq!(PhysicalRange::default(), range(0, 0));
}

allocation_cases! {
    allocation_zero_rejected: 0 => Err("zero-sized boot allocation");
    allocation_one_byte: 1 => Ok(PAGE_SIZE);
    allocation_last_unaligned_byte: PAGE_SIZE - 1 => Ok(PAGE_SIZE);
    allocation_exact_page: PAGE_SIZE => Ok(PAGE_SIZE);
    allocation_one_over_page: PAGE_SIZE + 1 => Ok(2 * PAGE_SIZE);
    allocation_two_pages_plus_one: 2 * PAGE_SIZE + 1 => Ok(3 * PAGE_SIZE);
    allocation_largest_aligned: u64::MAX & !(PAGE_SIZE - 1) => Ok(u64::MAX & !(PAGE_SIZE - 1));
    allocation_overflow_above_largest: (u64::MAX & !(PAGE_SIZE - 1)) + 1 => Err("boot allocation size overflow");
    allocation_max_size: u64::MAX => Err("boot allocation size overflow");
}

#[test]
fn allocation_rounding_matches_reference() {
    for size in [1, 2, 4095, 4096, 4097, 8191, 8192, 0x1234_5678] {
        let expected = (size + PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
        assert_eq!(page_allocation_size(size), Ok(expected));
    }
}

#[test]
fn page_frame_cursor_walks_three_frames() {
    let mut cursor = PageFrameCursor::new(range(0x2000, 3 * PAGE_SIZE)).unwrap();
    assert_eq!(cursor.next_frame(), Ok(0x2000));
    assert_eq!(cursor.next_frame(), Ok(0x3000));
    assert_eq!(cursor.next_frame(), Ok(0x4000));
    assert_eq!(cursor.next_frame(), Err("page-table arena exhausted"));
}

#[test]
fn page_frame_cursor_stops_at_end() {
    let mut cursor = PageFrameCursor::new(range(0x1000, PAGE_SIZE)).unwrap();
    assert_eq!(cursor.next_frame(), Ok(0x1000));
    assert_eq!(cursor.next_frame(), Err("page-table arena exhausted"));
}

#[test]
fn page_frame_cursor_repeated_exhaustion_is_stable() {
    let mut cursor = PageFrameCursor::new(range(0x1000, PAGE_SIZE)).unwrap();
    assert_eq!(cursor.next_frame(), Ok(0x1000));
    for _ in 0..3 {
        assert_eq!(cursor.next_frame(), Err("page-table arena exhausted"));
    }
}

#[test]
fn page_frame_cursor_reaches_top_of_address_space() {
    let base = (u64::MAX & !(PAGE_SIZE - 1)) - PAGE_SIZE;
    let mut cursor = PageFrameCursor::new(range(base, PAGE_SIZE)).unwrap();
    assert_eq!(cursor.next_frame(), Ok(base));
    assert_eq!(cursor.next_frame(), Err("page-table cursor overflow"));
}

cursor_rejections! {
    page_frame_cursor_rejects_zero_base: 0, PAGE_SIZE;
    page_frame_cursor_rejects_unaligned_base: 0x1001, PAGE_SIZE;
    page_frame_cursor_rejects_zero_size: 0x1000, 0;
    page_frame_cursor_rejects_unaligned_size: 0x1000, PAGE_SIZE + 1;
    page_frame_cursor_rejects_overflow: u64::MAX - PAGE_SIZE + 1, 2 * PAGE_SIZE;
}

#[test]
fn memory_map_builder_accepts_empty_reservations() {
    let mut output = empty_output::<1>();
    let mut builder = MemoryMapBuilder::new(&mut output, &[]).unwrap();
    builder
        .push(region(0x1000, PAGE_SIZE, MemoryKind::Free))
        .unwrap();
    assert_eq!(builder.len(), 1);
    assert_region(output[0], 0x1000, PAGE_SIZE, MemoryKind::Free);
}

#[test]
fn memory_map_builder_ignores_empty_descriptor() {
    let mut output = empty_output::<1>();
    let mut builder = MemoryMapBuilder::new(&mut output, &[]).unwrap();
    builder.push(region(u64::MAX, 0, MemoryKind::Free)).unwrap();
    assert_eq!(builder.len(), 0);
}

#[test]
fn memory_map_builder_preserves_unreserved_free() {
    let reservations = [range(0x8000, PAGE_SIZE)];
    let mut output = empty_output::<1>();
    let mut builder = MemoryMapBuilder::new(&mut output, &reservations).unwrap();
    builder
        .push(region(0x1000, 0x6000, MemoryKind::Free))
        .unwrap();
    assert_eq!(builder.len(), 1);
    assert_region(output[0], 0x1000, 0x6000, MemoryKind::Free);
}

#[test]
fn memory_map_builder_splits_one_reservation() {
    let reservations = [range(0x3000, PAGE_SIZE)];
    let mut output = empty_output::<3>();
    let mut builder = MemoryMapBuilder::new(&mut output, &reservations).unwrap();
    builder
        .push(region(0x1000, 0x5000, MemoryKind::Free))
        .unwrap();
    assert_eq!(builder.len(), 3);
    assert_regions(
        &output[..3],
        &[
            region(0x1000, 0x2000, MemoryKind::Free),
            region(0x3000, PAGE_SIZE, MemoryKind::Reserved),
            region(0x4000, 0x2000, MemoryKind::Free),
        ],
    );
}

#[test]
fn memory_map_builder_splits_multiple_reservations() {
    let reservations = [range(0x2000, PAGE_SIZE), range(0x5000, PAGE_SIZE)];
    let mut output = empty_output::<5>();
    let mut builder = MemoryMapBuilder::new(&mut output, &reservations).unwrap();
    builder
        .push(region(0x1000, 0x6000, MemoryKind::Free))
        .unwrap();
    assert_eq!(builder.len(), 5);
    assert_region(output[1], 0x2000, PAGE_SIZE, MemoryKind::Reserved);
    assert_region(output[3], 0x5000, PAGE_SIZE, MemoryKind::Reserved);
    assert_region(output[4], 0x6000, PAGE_SIZE, MemoryKind::Free);
}

#[test]
fn memory_map_builder_reservation_at_start() {
    let reservations = [range(0x1000, PAGE_SIZE)];
    let mut output = empty_output::<2>();
    let mut builder = MemoryMapBuilder::new(&mut output, &reservations).unwrap();
    builder
        .push(region(0x1000, 2 * PAGE_SIZE, MemoryKind::Free))
        .unwrap();
    assert_region(output[0], 0x1000, PAGE_SIZE, MemoryKind::Reserved);
    assert_region(output[1], 0x2000, PAGE_SIZE, MemoryKind::Free);
}

#[test]
fn memory_map_builder_reservation_at_end() {
    let reservations = [range(0x2000, PAGE_SIZE)];
    let mut output = empty_output::<2>();
    let mut builder = MemoryMapBuilder::new(&mut output, &reservations).unwrap();
    builder
        .push(region(0x1000, 2 * PAGE_SIZE, MemoryKind::Free))
        .unwrap();
    assert_region(output[0], 0x1000, PAGE_SIZE, MemoryKind::Free);
    assert_region(output[1], 0x2000, PAGE_SIZE, MemoryKind::Reserved);
}

#[test]
fn memory_map_builder_reservation_covers_descriptor() {
    let reservations = [range(0x1000, 3 * PAGE_SIZE)];
    let mut output = empty_output::<1>();
    let mut builder = MemoryMapBuilder::new(&mut output, &reservations).unwrap();
    builder
        .push(region(0x2000, PAGE_SIZE, MemoryKind::Reclaim))
        .unwrap();
    assert_eq!(builder.len(), 1);
    assert_region(output[0], 0x2000, PAGE_SIZE, MemoryKind::Reserved);
}

#[test]
fn memory_map_builder_clips_reservation_from_left() {
    let reservations = [range(0x1000, 2 * PAGE_SIZE)];
    let mut output = empty_output::<3>();
    let mut builder = MemoryMapBuilder::new(&mut output, &reservations).unwrap();
    builder
        .push(region(0x2000, 3 * PAGE_SIZE, MemoryKind::Free))
        .unwrap();
    assert_eq!(builder.len(), 2);
    assert_region(output[0], 0x2000, PAGE_SIZE, MemoryKind::Reserved);
    assert_region(output[1], 0x3000, 2 * PAGE_SIZE, MemoryKind::Free);
}

#[test]
fn memory_map_builder_clips_reservation_from_right() {
    let reservations = [range(0x3000, 2 * PAGE_SIZE)];
    let mut output = empty_output::<3>();
    let mut builder = MemoryMapBuilder::new(&mut output, &reservations).unwrap();
    builder
        .push(region(0x1000, 3 * PAGE_SIZE, MemoryKind::Free))
        .unwrap();
    assert_eq!(builder.len(), 2);
    assert_region(output[0], 0x1000, 2 * PAGE_SIZE, MemoryKind::Free);
    assert_region(output[1], 0x3000, PAGE_SIZE, MemoryKind::Reserved);
}

#[test]
fn memory_map_builder_reservation_spans_descriptors() {
    let reservations = [range(0x2000, 3 * PAGE_SIZE)];
    let mut output = empty_output::<3>();
    let mut builder = MemoryMapBuilder::new(&mut output, &reservations).unwrap();
    builder
        .push(region(0x1000, 2 * PAGE_SIZE, MemoryKind::Free))
        .unwrap();
    builder
        .push(region(0x3000, 3 * PAGE_SIZE, MemoryKind::Free))
        .unwrap();
    assert_eq!(builder.len(), 3);
    assert_region(output[0], 0x1000, PAGE_SIZE, MemoryKind::Free);
    assert_region(output[1], 0x2000, 3 * PAGE_SIZE, MemoryKind::Reserved);
    assert_region(output[2], 0x5000, PAGE_SIZE, MemoryKind::Free);
}

#[test]
fn memory_map_builder_merges_adjacent_same_kind() {
    let mut output = empty_output::<1>();
    let mut builder = MemoryMapBuilder::new(&mut output, &[]).unwrap();
    builder
        .push(region(0x1000, PAGE_SIZE, MemoryKind::Free))
        .unwrap();
    builder
        .push(region(0x2000, PAGE_SIZE, MemoryKind::Free))
        .unwrap();
    assert_eq!(builder.len(), 1);
    assert_region(output[0], 0x1000, 2 * PAGE_SIZE, MemoryKind::Free);
}

#[test]
fn memory_map_builder_merges_across_empty_descriptor() {
    let mut output = empty_output::<1>();
    let mut builder = MemoryMapBuilder::new(&mut output, &[]).unwrap();
    builder
        .push(region(0x1000, PAGE_SIZE, MemoryKind::Reserved))
        .unwrap();
    builder
        .push(region(0x2000, 0, MemoryKind::Reserved))
        .unwrap();
    builder
        .push(region(0x2000, PAGE_SIZE, MemoryKind::Reserved))
        .unwrap();
    assert_eq!(builder.len(), 1);
    assert_region(output[0], 0x1000, 2 * PAGE_SIZE, MemoryKind::Reserved);
}

#[test]
fn memory_map_builder_does_not_merge_different_kinds() {
    let mut output = empty_output::<2>();
    let mut builder = MemoryMapBuilder::new(&mut output, &[]).unwrap();
    builder
        .push(region(0x1000, PAGE_SIZE, MemoryKind::Free))
        .unwrap();
    builder
        .push(region(0x2000, PAGE_SIZE, MemoryKind::Reclaim))
        .unwrap();
    assert_eq!(builder.len(), 2);
}

#[test]
fn memory_map_builder_does_not_merge_address_gap() {
    let mut output = empty_output::<2>();
    let mut builder = MemoryMapBuilder::new(&mut output, &[]).unwrap();
    builder
        .push(region(0x1000, PAGE_SIZE, MemoryKind::Free))
        .unwrap();
    builder
        .push(region(0x3000, PAGE_SIZE, MemoryKind::Free))
        .unwrap();
    assert_eq!(builder.len(), 2);
}

#[test]
fn memory_map_builder_nonfree_ignores_reservations() {
    let reservations = [range(0x2000, PAGE_SIZE)];
    let mut output = empty_output::<1>();
    let mut builder = MemoryMapBuilder::new(&mut output, &reservations).unwrap();
    builder
        .push(region(0x1000, 2 * PAGE_SIZE, MemoryKind::Bad))
        .unwrap();
    assert_eq!(builder.len(), 1);
    assert_region(output[0], 0x1000, 2 * PAGE_SIZE, MemoryKind::Bad);
}

#[test]
fn memory_map_builder_exact_capacity() {
    let mut output = empty_output::<1>();
    let mut builder = MemoryMapBuilder::new(&mut output, &[]).unwrap();
    builder
        .push(region(0x1000, PAGE_SIZE, MemoryKind::Free))
        .unwrap();
    assert_eq!(builder.len(), 1);
}

#[test]
fn memory_map_builder_capacity_exceeded() {
    let mut output = empty_output::<1>();
    let mut builder = MemoryMapBuilder::new(&mut output, &[]).unwrap();
    builder
        .push(region(0x1000, PAGE_SIZE, MemoryKind::Free))
        .unwrap();
    assert_eq!(
        builder.push(region(0x3000, PAGE_SIZE, MemoryKind::Free)),
        Err("boot memory map capacity exceeded")
    );
    assert_eq!(builder.len(), 1);
}

#[test]
fn memory_map_builder_merge_saves_capacity() {
    let mut output = empty_output::<1>();
    let mut builder = MemoryMapBuilder::new(&mut output, &[]).unwrap();
    builder
        .push(region(0x1000, PAGE_SIZE, MemoryKind::Free))
        .unwrap();
    builder
        .push(region(0x2000, PAGE_SIZE, MemoryKind::Free))
        .unwrap();
    assert_eq!(builder.len(), 1);
}

#[test]
fn memory_map_builder_zero_output_capacity() {
    let reservations = [range(0x2000, PAGE_SIZE)];
    let mut output = [];
    let mut builder = MemoryMapBuilder::new(&mut output, &reservations).unwrap();
    assert!(builder
        .push(region(0x1000, PAGE_SIZE, MemoryKind::Free))
        .is_err());
}

#[test]
fn memory_map_builder_descriptor_overflow() {
    let mut output = empty_output::<1>();
    let mut builder = MemoryMapBuilder::new(&mut output, &[]).unwrap();
    assert_eq!(
        builder.push(region(u64::MAX, 1, MemoryKind::Free)),
        Err("memory descriptor overflow")
    );
}

#[test]
fn memory_map_builder_rejects_unaligned_descriptors() {
    for (base, size) in [(0x1001, PAGE_SIZE), (0x1000, PAGE_SIZE + 1)] {
        let mut output = empty_output::<1>();
        let mut builder = MemoryMapBuilder::new(&mut output, &[]).unwrap();
        for kind in [MemoryKind::Free, MemoryKind::Reserved] {
            assert_eq!(
                builder.push(region(base, size, kind)),
                Err("unaligned memory descriptor")
            );
        }
        assert_eq!(builder.len(), 0);
        assert_eq!(output[0].kind, MemoryKind::Null);
    }
}

#[test]
fn memory_map_builder_rejects_overlapping_descriptors() {
    for (first, second, expected_len) in [
        (
            region(0x1000, 2 * PAGE_SIZE, MemoryKind::Free),
            region(0x2000, 2 * PAGE_SIZE, MemoryKind::Free),
            1,
        ),
        (
            region(0x1000, 2 * PAGE_SIZE, MemoryKind::Reserved),
            region(0x2000, PAGE_SIZE, MemoryKind::Bad),
            1,
        ),
        (
            region(0x3000, 2 * PAGE_SIZE, MemoryKind::Reclaim),
            region(0x2000, 2 * PAGE_SIZE, MemoryKind::Reclaim),
            1,
        ),
    ] {
        let mut output = empty_output::<4>();
        let mut builder = MemoryMapBuilder::new(&mut output, &[]).unwrap();
        builder.push(first).unwrap();
        assert_eq!(
            builder.push(second),
            Err("overlapping memory descriptors")
        );
        assert_eq!(builder.len(), expected_len);
    }
}

#[test]
fn memory_map_builder_allows_unsorted_disjoint_descriptors() {
    let mut output = empty_output::<2>();
    let mut builder = MemoryMapBuilder::new(&mut output, &[]).unwrap();
    builder
        .push(region(0x3000, PAGE_SIZE, MemoryKind::Reclaim))
        .unwrap();
    builder
        .push(region(0x1000, PAGE_SIZE, MemoryKind::Free))
        .unwrap();
    assert_eq!(builder.len(), 2);
    assert_region(output[0], 0x3000, PAGE_SIZE, MemoryKind::Reclaim);
    assert_region(output[1], 0x1000, PAGE_SIZE, MemoryKind::Free);
}

#[test]
fn memory_map_builder_reservation_after_descriptor() {
    let reservations = [range(0x5000, PAGE_SIZE)];
    let mut output = empty_output::<1>();
    let mut builder = MemoryMapBuilder::new(&mut output, &reservations).unwrap();
    builder
        .push(region(0x1000, PAGE_SIZE, MemoryKind::Free))
        .unwrap();
    assert_eq!(builder.len(), 1);
    assert_region(output[0], 0x1000, PAGE_SIZE, MemoryKind::Free);
}

#[test]
fn memory_map_builder_accepts_adjacent_reservations() {
    let reservations = [range(0x2000, PAGE_SIZE), range(0x3000, PAGE_SIZE)];
    let mut output = empty_output::<2>();
    let mut builder = MemoryMapBuilder::new(&mut output, &reservations).unwrap();
    builder
        .push(region(0x1000, 3 * PAGE_SIZE, MemoryKind::Free))
        .unwrap();
    assert_eq!(builder.len(), 2);
    assert_region(output[1], 0x2000, 2 * PAGE_SIZE, MemoryKind::Reserved);
}

reservation_rejections! {
    memory_map_builder_rejects_empty_reservation: [range(0x1000, 0)];
    memory_map_builder_rejects_unaligned_base: [range(0x1001, PAGE_SIZE)];
    memory_map_builder_rejects_unaligned_size: [range(0x1000, PAGE_SIZE + 1)];
    memory_map_builder_rejects_descending_reservations: [range(0x3000, PAGE_SIZE), range(0x1000, PAGE_SIZE)];
    memory_map_builder_rejects_overlapping_reservations: [range(0x1000, 2 * PAGE_SIZE), range(0x2000, PAGE_SIZE)];
    memory_map_builder_rejects_overflowing_reservation: [range(u64::MAX - PAGE_SIZE + 1, 2 * PAGE_SIZE)];
}

macro_rules! direct_map_initial_cases {
    ($($name:ident: $limit:expr => $end:expr);* $(;)?) => {
        $(
            #[test]
            fn $name() {
                let plan = DirectMapPlan::new($limit, range(0x1000, PAGE_SIZE)).unwrap();
                assert_eq!(plan.end(), $end);
            }
        )*
    };
}

direct_map_initial_cases! {
    direct_map_one_gib_limit: GIB => GIB;
    direct_map_two_gib_limit: 2 * GIB => 2 * GIB;
    direct_map_eight_gib_limit: 8 * GIB => INITIAL_ALLOCATION_LIMIT;
    direct_map_sixteen_gib_limit: 16 * GIB => INITIAL_ALLOCATION_LIMIT;
    direct_map_one_tib_limit: 1024 * GIB => INITIAL_ALLOCATION_LIMIT;
}

#[test]
fn direct_map_rejects_invalid_limits() {
    for limit in [0, GIB / 2, 3 * GIB, u64::MAX] {
        assert!(DirectMapPlan::new(limit, range(0x1000, PAGE_SIZE)).is_err());
    }
}

#[test]
fn direct_map_rejects_zero_loader_base() {
    assert!(DirectMapPlan::new(8 * GIB, range(0, PAGE_SIZE)).is_err());
}

#[test]
fn direct_map_rejects_empty_loader() {
    assert!(DirectMapPlan::new(8 * GIB, range(0x1000, 0)).is_err());
}

#[test]
fn direct_map_rejects_overflowing_loader() {
    assert!(DirectMapPlan::new(8 * GIB, range(u64::MAX, 1)).is_err());
}

#[test]
fn direct_map_include_empty_is_noop() {
    let mut plan = DirectMapPlan::new(8 * GIB, range(0x1000, PAGE_SIZE)).unwrap();
    let before = plan.end();
    plan.include(range(u64::MAX, 0)).unwrap();
    assert_eq!(plan.end(), before);
}

#[test]
fn direct_map_include_below_initial_window_is_noop() {
    let mut plan = DirectMapPlan::new(8 * GIB, range(0x1000, PAGE_SIZE)).unwrap();
    plan.include(range(GIB - PAGE_SIZE, PAGE_SIZE)).unwrap();
    assert_eq!(plan.end(), INITIAL_ALLOCATION_LIMIT);
}

#[test]
fn direct_map_include_rounds_up_to_gib() {
    let mut plan = DirectMapPlan::new(16 * GIB, range(0x1000, PAGE_SIZE)).unwrap();
    plan.include(range(8 * GIB, 1)).unwrap();
    assert_eq!(plan.end(), 9 * GIB);
}

#[test]
fn direct_map_include_exact_boundary() {
    let mut plan = DirectMapPlan::new(16 * GIB, range(0x1000, PAGE_SIZE)).unwrap();
    plan.include(range(7 * GIB + PAGE_SIZE, GIB - PAGE_SIZE))
        .unwrap();
    assert_eq!(plan.end(), 8 * GIB);
}

#[test]
fn direct_map_include_at_maximum_window() {
    // The CPU must be able to address the whole HHDM window.
    let mut plan = DirectMapPlan::new(8 * 1024 * GIB, range(0x1000, PAGE_SIZE)).unwrap();
    plan.include(range(MAX_DIRECT_MAP - PAGE_SIZE, PAGE_SIZE))
        .unwrap();
    assert_eq!(plan.end(), MAX_DIRECT_MAP);
}

#[test]
fn direct_map_include_above_cpu_limit() {
    let mut plan = DirectMapPlan::new(4 * GIB, range(0x1000, PAGE_SIZE)).unwrap();
    assert!(plan
        .include(range(4 * GIB - PAGE_SIZE, PAGE_SIZE + 1))
        .is_err());
    assert_eq!(plan.end(), 4 * GIB);
}

#[test]
fn direct_map_include_above_maximum_window() {
    let mut plan = DirectMapPlan::new(8 * 1024 * GIB, range(0x1000, PAGE_SIZE)).unwrap();
    assert!(plan.include(range(MAX_DIRECT_MAP, 1)).is_err());
}

#[test]
fn direct_map_include_overflow() {
    let mut plan = DirectMapPlan::new(1024 * GIB, range(0x1000, PAGE_SIZE)).unwrap();
    assert!(plan.include(range(u64::MAX, 1)).is_err());
}

#[test]
fn direct_map_covers_exact_end() {
    let plan = DirectMapPlan::new(8 * GIB, range(0x1000, PAGE_SIZE)).unwrap();
    assert!(plan.covers(range(0, INITIAL_ALLOCATION_LIMIT)));
    assert!(plan.covers(range(INITIAL_ALLOCATION_LIMIT, 0)));
}

#[test]
fn direct_map_does_not_cover_beyond_end() {
    let plan = DirectMapPlan::new(8 * GIB, range(0x1000, PAGE_SIZE)).unwrap();
    assert!(!plan.covers(range(INITIAL_ALLOCATION_LIMIT, 1)));
}

#[test]
fn direct_map_covers_rejects_overflow() {
    let plan = DirectMapPlan::new(8 * GIB, range(0x1000, PAGE_SIZE)).unwrap();
    assert!(!plan.covers(range(u64::MAX, 1)));
}

#[test]
fn direct_map_end_is_monotonic() {
    let mut plan = DirectMapPlan::new(16 * GIB, range(0x1000, PAGE_SIZE)).unwrap();
    plan.include(range(12 * GIB, PAGE_SIZE)).unwrap();
    let end = plan.end();
    plan.include(range(2 * GIB, PAGE_SIZE)).unwrap();
    assert_eq!(plan.end(), end);
}

macro_rules! page_range_cases {
    ($($name:ident: $base:expr, $size:expr => $expected:expr);* $(;)?) => {
        $(
            #[test]
            fn $name() {
                assert_eq!(page_range(range($base, $size)), $expected);
            }
        )*
    };
}

page_range_cases! {
    page_range_zero_is_canonical: u64::MAX, 0 => Ok(range(0, 0));
    page_range_aligned_exact: 0x2000, PAGE_SIZE => Ok(range(0x2000, PAGE_SIZE));
    page_range_rounds_size: 0x2000, PAGE_SIZE + 1 => Ok(range(0x2000, 2 * PAGE_SIZE));
    page_range_rounds_base: 0x2001, PAGE_SIZE => Ok(range(0x2000, 2 * PAGE_SIZE));
    page_range_rounds_both: 0x2001, 1 => Ok(range(0x2000, PAGE_SIZE));
    page_range_rejects_range_overflow: u64::MAX, 1 => Err("physical range overflow");
}

#[test]
fn page_range_rejects_rounded_end_overflow() {
    assert_eq!(
        page_range(range(u64::MAX - PAGE_SIZE + 1, PAGE_SIZE - 1)),
        Err("physical range overflow")
    );
}

#[test]
fn page_range_is_idempotent() {
    for input in [range(0, 0), range(0x2001, 1), range(0x3456, 0x4567)] {
        let once = page_range(input).unwrap();
        assert_eq!(page_range(once), Ok(once));
    }
}

macro_rules! overlap_cases {
    ($($name:ident: $a:expr, $b:expr => $expected:expr);* $(;)?) => {
        $(
            #[test]
            fn $name() {
                assert_eq!(overlaps($a, $b), $expected);
                assert_eq!(overlaps($b, $a), $expected);
            }
        )*
    };
}

overlap_cases! {
    overlaps_identical: range(0x1000, PAGE_SIZE), range(0x1000, PAGE_SIZE) => true;
    overlaps_partial: range(0x1000, 2 * PAGE_SIZE), range(0x2000, 2 * PAGE_SIZE) => true;
    overlaps_contained: range(0x1000, 4 * PAGE_SIZE), range(0x2000, PAGE_SIZE) => true;
    overlaps_adjacent_left: range(0x1000, PAGE_SIZE), range(0x2000, PAGE_SIZE) => false;
    overlaps_adjacent_right: range(0x3000, PAGE_SIZE), range(0x2000, PAGE_SIZE) => false;
    overlaps_separated: range(0x1000, PAGE_SIZE), range(0x4000, PAGE_SIZE) => false;
    overlaps_zero_left: range(0, 0), range(0x1000, PAGE_SIZE) => false;
    overlaps_zero_right: range(0x1000, PAGE_SIZE), range(0, 0) => false;
    overlaps_both_zero: range(0, 0), range(0, 0) => false;
    overlaps_saturating_max: range(u64::MAX - 2, 2), range(u64::MAX - 1, 1) => true;
}

#[test]
fn overlaps_matches_reference_for_small_ranges() {
    for a_base in 0..8 {
        for a_size in 0..5 {
            for b_base in 0..8 {
                for b_size in 0..5 {
                    let a = range(a_base, a_size);
                    let b = range(b_base, b_size);
                    let expected = a_size != 0
                        && b_size != 0
                        && a_base < b_base + b_size
                        && b_base < a_base + a_size;
                    assert_eq!(overlaps(a, b), expected, "{a:?} {b:?}");
                }
            }
        }
    }
}

struct PlanFixture {
    kernel: Elf64Info,
    write_back: [PhysicalRange; 2],
    direct_map: DirectMapPlan,
    loader_image: PhysicalRange,
    framebuffer: PhysicalRange,
    environment: PhysicalRange,
}

impl PlanFixture {
    fn new() -> Self {
        let mut segments = [Segment {
            phys_addr: 0,
            virt_addr: 0,
            mem_size: 0,
            file_size: 0,
            file_offset: 0,
            flags: 0,
        }; 16];
        segments[0] = Segment {
            phys_addr: KERNEL_PHYS,
            virt_addr: KERNEL_VIRT_BASE,
            mem_size: 2 * PAGE_SIZE,
            file_size: PAGE_SIZE,
            file_offset: PAGE_SIZE,
            flags: PF_R | PF_X,
        };
        segments[1] = Segment {
            phys_addr: KERNEL_PHYS + 2 * PAGE_SIZE,
            virt_addr: KERNEL_VIRT_BASE + 2 * PAGE_SIZE,
            mem_size: PAGE_SIZE,
            file_size: PAGE_SIZE,
            file_offset: 2 * PAGE_SIZE,
            flags: PF_R,
        };
        let loader_image = range(0x40_0000, 2 * PAGE_SIZE);
        Self {
            kernel: Elf64Info {
                entry: KERNEL_VIRT_BASE + 0x10,
                segments,
                segment_count: 2,
                phys_base: KERNEL_PHYS,
                phys_end: KERNEL_PHYS + 3 * PAGE_SIZE,
            },
            write_back: [range(0x10_0000, 0x10_0000), range(0x40_0000, 0x10_0000)],
            direct_map: DirectMapPlan::new(8 * GIB, loader_image).unwrap(),
            loader_image,
            framebuffer: range(0x70_0000, PAGE_SIZE),
            environment: range(0x60_0000, PAGE_SIZE),
        }
    }

    fn plan(&self) -> MappingPlan<'_> {
        MappingPlan {
            direct_map: self.direct_map,
            kernel: &self.kernel,
            loader_image: self.loader_image,
            write_back: &self.write_back,
            framebuffer: self.framebuffer,
            environment: self.environment,
            guards: &[],
        }
    }
}

fn assert_invalid_plan(fixture: PlanFixture) {
    assert!(fixture.plan().validate().is_err());
}

#[test]
fn mapping_plan_accepts_valid_layout() {
    assert!(PlanFixture::new().plan().validate().is_ok());
}

#[test]
fn mapping_plan_accepts_empty_framebuffer_and_environment() {
    let mut fixture = PlanFixture::new();
    fixture.framebuffer = range(0, 0);
    fixture.environment = range(0, 0);
    assert!(fixture.plan().validate().is_ok());
}

#[test]
fn mapping_plan_rejects_zero_kernel_base() {
    let mut fixture = PlanFixture::new();
    fixture.kernel.phys_base = 0;
    assert_invalid_plan(fixture);
}

#[test]
fn mapping_plan_rejects_unaligned_kernel_base() {
    let mut fixture = PlanFixture::new();
    fixture.kernel.phys_base += 1;
    assert_invalid_plan(fixture);
}

#[test]
fn mapping_plan_rejects_empty_kernel_extent() {
    let mut fixture = PlanFixture::new();
    fixture.kernel.phys_end = fixture.kernel.phys_base;
    assert_invalid_plan(fixture);
}

#[test]
fn mapping_plan_rejects_inverted_kernel_extent() {
    let mut fixture = PlanFixture::new();
    fixture.kernel.phys_end = fixture.kernel.phys_base - PAGE_SIZE;
    assert_invalid_plan(fixture);
}

#[test]
fn mapping_plan_rejects_zero_segment_count() {
    let mut fixture = PlanFixture::new();
    fixture.kernel.segment_count = 0;
    assert_invalid_plan(fixture);
}

#[test]
fn mapping_plan_rejects_zero_sized_segment() {
    let mut fixture = PlanFixture::new();
    fixture.kernel.segments[0].mem_size = 0;
    assert_invalid_plan(fixture);
}

#[test]
fn mapping_plan_rejects_segment_below_kernel() {
    let mut fixture = PlanFixture::new();
    fixture.kernel.segments[0].phys_addr = KERNEL_PHYS - PAGE_SIZE;
    assert_invalid_plan(fixture);
}

#[test]
fn mapping_plan_rejects_segment_above_kernel() {
    let mut fixture = PlanFixture::new();
    fixture.kernel.segments[1].phys_addr = KERNEL_PHYS + 4 * PAGE_SIZE;
    assert_invalid_plan(fixture);
}

#[test]
fn mapping_plan_rejects_unsorted_segments() {
    let mut fixture = PlanFixture::new();
    fixture.kernel.segments.swap(0, 1);
    assert_invalid_plan(fixture);
}

#[test]
fn mapping_plan_rejects_unknown_segment_flags() {
    let mut fixture = PlanFixture::new();
    fixture.kernel.segments[0].flags |= 1 << 3;
    assert_invalid_plan(fixture);
}

#[test]
fn mapping_plan_rejects_writable_executable_segment() {
    let mut fixture = PlanFixture::new();
    fixture.kernel.segments[0].flags |= PF_W;
    assert_invalid_plan(fixture);
}

#[test]
fn mapping_plan_rejects_virtual_physical_disagreement() {
    let mut fixture = PlanFixture::new();
    fixture.kernel.segments[1].virt_addr += PAGE_SIZE;
    assert_invalid_plan(fixture);
}

#[test]
fn mapping_plan_rejects_permission_change_within_page() {
    let mut fixture = PlanFixture::new();
    fixture.kernel.segments[0].mem_size = PAGE_SIZE + 1;
    fixture.kernel.segments[1].phys_addr = KERNEL_PHYS + PAGE_SIZE;
    fixture.kernel.segments[1].virt_addr = KERNEL_VIRT_BASE + PAGE_SIZE;
    fixture.kernel.phys_end = KERNEL_PHYS + 2 * PAGE_SIZE;
    assert_invalid_plan(fixture);
}

macro_rules! invalid_write_back_cases {
    ($($name:ident: $ranges:expr);* $(;)?) => {
        $(
            #[test]
            fn $name() {
                let mut fixture = PlanFixture::new();
                fixture.write_back = $ranges;
                assert_invalid_plan(fixture);
            }
        )*
    };
}

invalid_write_back_cases! {
    mapping_plan_rejects_zero_wb_range: [range(0, 0), range(0x40_0000, PAGE_SIZE)];
    mapping_plan_rejects_unaligned_wb_base: [range(0x10_0001, PAGE_SIZE), range(0x40_0000, PAGE_SIZE)];
    mapping_plan_rejects_unaligned_wb_size: [range(0x10_0000, PAGE_SIZE + 1), range(0x40_0000, PAGE_SIZE)];
    mapping_plan_rejects_unsorted_wb_ranges: [range(0x40_0000, PAGE_SIZE), range(0x10_0000, PAGE_SIZE)];
    mapping_plan_rejects_overlapping_wb_ranges: [range(0x10_0000, 2 * PAGE_SIZE), range(0x10_1000, PAGE_SIZE)];
    mapping_plan_rejects_overflowing_wb_range: [range(u64::MAX - PAGE_SIZE + 1, 2 * PAGE_SIZE), range(0x40_0000, PAGE_SIZE)];
}

#[test]
fn mapping_plan_rejects_kernel_outside_wb() {
    let mut fixture = PlanFixture::new();
    fixture.write_back = [range(0x18_0000, PAGE_SIZE), range(0x40_0000, PAGE_SIZE)];
    assert_invalid_plan(fixture);
}

#[test]
fn mapping_plan_rejects_loader_outside_wb() {
    let mut fixture = PlanFixture::new();
    fixture.write_back = [
        range(KERNEL_PHYS, 3 * PAGE_SIZE),
        range(0x50_0000, PAGE_SIZE),
    ];
    assert_invalid_plan(fixture);
}

#[test]
fn mapping_plan_rejects_kernel_crossing_wb_boundary() {
    let mut fixture = PlanFixture::new();
    fixture.write_back = [
        range(KERNEL_PHYS + PAGE_SIZE, PAGE_SIZE),
        range(0x40_0000, PAGE_SIZE),
    ];
    assert_invalid_plan(fixture);
}

#[test]
fn mapping_plan_rejects_loader_crossing_wb_boundary() {
    let mut fixture = PlanFixture::new();
    fixture.write_back = [
        range(KERNEL_PHYS, 3 * PAGE_SIZE),
        range(0x40_0000 + PAGE_SIZE, PAGE_SIZE),
    ];
    assert_invalid_plan(fixture);
}

#[test]
fn mapping_plan_rejects_empty_loader() {
    let mut fixture = PlanFixture::new();
    fixture.loader_image = range(0x40_0000, 0);
    assert_invalid_plan(fixture);
}

#[test]
fn mapping_plan_rejects_mapping_outside_direct_map() {
    let mut fixture = PlanFixture::new();
    fixture.direct_map = DirectMapPlan::new(GIB, range(0x1000, PAGE_SIZE)).unwrap();
    fixture.loader_image = range(2 * GIB, PAGE_SIZE);
    assert_invalid_plan(fixture);
}

macro_rules! overlapping_mapping_cases {
    ($($name:ident, $field:ident, $value:expr);* $(;)?) => {
        $(
            #[test]
            fn $name() {
                let mut fixture = PlanFixture::new();
                fixture.$field = $value;
                assert_invalid_plan(fixture);
            }
        )*
    };
}

overlapping_mapping_cases! {
    mapping_plan_rejects_kernel_loader_overlap, loader_image, range(KERNEL_PHYS + PAGE_SIZE, PAGE_SIZE);
    mapping_plan_rejects_kernel_framebuffer_overlap, framebuffer, range(KERNEL_PHYS + PAGE_SIZE, PAGE_SIZE);
    mapping_plan_rejects_loader_framebuffer_overlap, framebuffer, range(0x40_0000 + PAGE_SIZE, PAGE_SIZE);
    mapping_plan_rejects_environment_framebuffer_overlap, environment, range(0x70_0000, PAGE_SIZE);
    mapping_plan_rejects_kernel_environment_overlap, environment, range(KERNEL_PHYS + PAGE_SIZE, PAGE_SIZE);
    mapping_plan_rejects_loader_environment_overlap, environment, range(0x40_0000 + PAGE_SIZE, PAGE_SIZE);
}

#[test]
fn mapping_plan_rejects_oversized_framebuffer() {
    let mut fixture = PlanFixture::new();
    fixture.framebuffer = range(0x80_0000, GIB + PAGE_SIZE);
    assert_invalid_plan(fixture);
}

#[test]
fn mapping_plan_rejects_oversized_environment() {
    let mut fixture = PlanFixture::new();
    fixture.environment = range(0x80_0000, GIB + PAGE_SIZE);
    assert_invalid_plan(fixture);
}

#[test]
fn mapping_cache_marks_wb_as_zero() {
    let fixture = PlanFixture::new();
    assert_eq!(
        host_cache_flags(&fixture.plan(), range(KERNEL_PHYS, PAGE_SIZE)),
        Some(0)
    );
}

#[test]
fn mapping_cache_marks_gap_as_uc() {
    let fixture = PlanFixture::new();
    assert_eq!(
        host_cache_flags(&fixture.plan(), range(0x30_0000, PAGE_SIZE)),
        Some(UC)
    );
}

#[test]
fn mapping_cache_marks_framebuffer_as_uc() {
    let fixture = PlanFixture::new();
    assert_eq!(
        host_cache_flags(&fixture.plan(), fixture.framebuffer),
        Some(UC)
    );
}

#[test]
fn mapping_cache_framebuffer_overrides_wb() {
    let mut fixture = PlanFixture::new();
    fixture.write_back = [range(0x10_0000, 0x70_0000), range(0x80_0000, PAGE_SIZE)];
    let plan = fixture.plan();
    assert_eq!(host_cache_flags(&plan, fixture.framebuffer), Some(UC));
}

#[test]
fn mapping_cache_rejects_partial_framebuffer() {
    let mut fixture = PlanFixture::new();
    fixture.framebuffer = range(0x70_0000, 2 * PAGE_SIZE);
    let plan = fixture.plan();
    assert_eq!(
        host_cache_flags(&plan, range(0x70_0000, 3 * PAGE_SIZE)),
        None
    );
}

#[test]
fn mapping_cache_rejects_partial_wb() {
    let fixture = PlanFixture::new();
    let plan = fixture.plan();
    assert_eq!(
        host_cache_flags(&plan, range(0x1f_f000, 2 * PAGE_SIZE)),
        None
    );
}

#[test]
fn mapping_cache_uses_next_range_after_exact_wb_end() {
    let fixture = PlanFixture::new();
    let plan = fixture.plan();
    assert_eq!(
        host_cache_flags(&plan, range(0x20_0000, PAGE_SIZE)),
        Some(UC)
    );
}

#[test]
fn mapping_cache_ignores_empty_framebuffer() {
    let mut fixture = PlanFixture::new();
    fixture.framebuffer = range(u64::MAX, 0);
    assert_eq!(
        host_cache_flags(&fixture.plan(), range(KERNEL_PHYS, PAGE_SIZE)),
        Some(0)
    );
}

#[test]
fn firmware_agreement_accepts_empty_range() {
    let fixture = PlanFixture::new();
    let plan = fixture.plan();
    assert!(plan.agrees_with_firmware(range(u64::MAX, 0), true));
    assert!(plan.agrees_with_firmware(range(u64::MAX, 0), false));
}

#[test]
fn firmware_agreement_accepts_contained_wb() {
    let fixture = PlanFixture::new();
    let plan = fixture.plan();
    assert!(plan.agrees_with_firmware(range(KERNEL_PHYS, PAGE_SIZE), true));
}

#[test]
fn firmware_agreement_rejects_missing_wb_claim() {
    let fixture = PlanFixture::new();
    let plan = fixture.plan();
    assert!(!plan.agrees_with_firmware(range(0x30_0000, PAGE_SIZE), true));
}

#[test]
fn firmware_agreement_rejects_wb_range_claimed_non_wb() {
    let fixture = PlanFixture::new();
    let plan = fixture.plan();
    assert!(!plan.agrees_with_firmware(range(KERNEL_PHYS, PAGE_SIZE), false));
}

#[test]
fn firmware_agreement_accepts_non_wb_gap() {
    let fixture = PlanFixture::new();
    let plan = fixture.plan();
    assert!(plan.agrees_with_firmware(range(0x30_0000, PAGE_SIZE), false));
}

#[test]
fn firmware_agreement_rejects_partial_wb_claim() {
    let fixture = PlanFixture::new();
    let plan = fixture.plan();
    assert!(!plan.agrees_with_firmware(range(0x1f_f000, 2 * PAGE_SIZE), true));
    assert!(!plan.agrees_with_firmware(range(0x1f_f000, 2 * PAGE_SIZE), false));
}

#[test]
fn firmware_agreement_handles_boundaries() {
    let fixture = PlanFixture::new();
    let plan = fixture.plan();
    assert!(plan.agrees_with_firmware(range(0xf_f000, PAGE_SIZE), false));
    assert!(plan.agrees_with_firmware(range(0x20_0000, PAGE_SIZE), false));
}

#[test]
fn firmware_agreement_ignores_framebuffer_override() {
    let fixture = PlanFixture::new();
    let plan = fixture.plan();
    assert!(plan.agrees_with_firmware(range(0x70_0000, PAGE_SIZE), false));
    assert!(!plan.agrees_with_firmware(range(0x70_0000, PAGE_SIZE), true));
}

#[test]
fn firmware_agreement_overflowing_range_is_not_wb() {
    let fixture = PlanFixture::new();
    let plan = fixture.plan();
    assert!(!plan.agrees_with_firmware(range(u64::MAX, 1), true));
    assert!(plan.agrees_with_firmware(range(u64::MAX, 1), false));
}

#[test]
fn mapping_table_pages_are_bounded() {
    let fixture = PlanFixture::new();
    let pages = fixture.plan().table_pages().unwrap();
    assert!(pages > 5);
    assert!(pages < 1024);
}

#[test]
fn mapping_table_pages_propagate_validation_error() {
    let mut fixture = PlanFixture::new();
    fixture.kernel.segment_count = 0;
    assert!(fixture.plan().table_pages().is_err());
}

#[test]
fn guard_page_is_split_out_of_both_aliases() {
    let mut fixture = PlanFixture::new();
    // Extend WB so the guard chunk is plain cached RAM, not an MMIO gap that
    // would already force a 4 KiB split.
    fixture.write_back[0] = range(0x10_0000, 0x30_0000);
    let plain_pages = fixture.plan().table_pages().unwrap();
    let guard = range(0x22_0000, PAGE_SIZE);
    let guards = [guard];
    let plan = MappingPlan {
        guards: &guards,
        ..fixture.plan()
    };
    // One extra PT per alias (identity + HHDM) for the 2 MiB chunk holding
    // the guard, which would otherwise be mapped with a huge page.
    let pages = plan.table_pages().unwrap();
    assert_eq!(pages, plain_pages + 2);

    let mut words = vec![0u64; (pages * PAGE_SIZE / 8) as usize];
    let base = 0x18_0000;
    assert_eq!(build_page_tables(&mut words, base, &plan), Ok(base));

    // An arena placed inside a guard page would become unreachable through
    // the HHDM after the switch: it must be rejected.
    let mut words = vec![0u64; (pages * PAGE_SIZE / 8 + 512) as usize];
    assert!(build_page_tables(&mut words, guard.base, &plan).is_err());
}

#[test]
fn build_page_tables_uses_host_slice_only() {
    let fixture = PlanFixture::new();
    let plan = fixture.plan();
    let pages = plan.table_pages().unwrap();
    let mut words = vec![0xAAAA_AAAA_AAAA_AAAA; (pages * PAGE_SIZE / 8) as usize + 1];
    let trailing = *words.last().unwrap();
    let base = 0x18_0000;
    assert_eq!(build_page_tables(&mut words, base, &plan), Ok(base));
    assert_eq!(*words.last().unwrap(), trailing);
    assert!(words[..words.len() - 1].iter().any(|&word| word != 0));
}

#[test]
fn build_page_tables_rejects_short_arena() {
    let fixture = PlanFixture::new();
    let plan = fixture.plan();
    let pages = plan.table_pages().unwrap();
    let mut words = vec![0; (pages * PAGE_SIZE / 8) as usize - 1];
    assert!(build_page_tables(&mut words, 0x18_0000, &plan).is_err());
}

#[test]
fn build_page_tables_rejects_zero_base() {
    let fixture = PlanFixture::new();
    let plan = fixture.plan();
    let mut words = vec![0; (plan.table_pages().unwrap() * PAGE_SIZE / 8) as usize];
    assert!(build_page_tables(&mut words, 0, &plan).is_err());
}

#[test]
fn build_page_tables_rejects_unaligned_base() {
    let fixture = PlanFixture::new();
    let plan = fixture.plan();
    let mut words = vec![0; (plan.table_pages().unwrap() * PAGE_SIZE / 8) as usize];
    assert!(build_page_tables(&mut words, 0x20_0001, &plan).is_err());
}

#[test]
fn build_page_tables_rejects_kernel_overlap() {
    let fixture = PlanFixture::new();
    let plan = fixture.plan();
    let mut words = vec![0; (plan.table_pages().unwrap() * PAGE_SIZE / 8) as usize];
    assert!(build_page_tables(&mut words, KERNEL_PHYS, &plan).is_err());
}

#[test]
fn build_page_tables_rejects_framebuffer_overlap() {
    let mut fixture = PlanFixture::new();
    fixture.framebuffer = range(0x18_0000, PAGE_SIZE);
    let plan = fixture.plan();
    assert!(plan.validate().is_ok());
    let mut words = vec![0; (plan.table_pages().unwrap() * PAGE_SIZE / 8) as usize];
    assert!(build_page_tables(&mut words, 0x18_0000, &plan).is_err());
}

#[test]
fn build_page_tables_rejects_non_wb_arena() {
    let fixture = PlanFixture::new();
    let plan = fixture.plan();
    let mut words = vec![0; (plan.table_pages().unwrap() * PAGE_SIZE / 8) as usize];
    assert!(build_page_tables(&mut words, 0x30_0000, &plan).is_err());
}

#[test]
fn page_table_constants_are_distinct_high_windows() {
    assert_eq!(FRAMEBUFFER_BASE >> 48, 0xFFFF);
    assert_eq!(ENVIRONMENT_BASE >> 48, 0xFFFF);
    assert_eq!(HHDM_OFFSET >> 48, 0xFFFF);
    assert_ne!(FRAMEBUFFER_BASE, ENVIRONMENT_BASE);
    assert_ne!(FRAMEBUFFER_BASE, HHDM_OFFSET);
    assert_ne!(ENVIRONMENT_BASE, HHDM_OFFSET);
}

fn ucs2(value: &str) -> Vec<u16> {
    value.encode_utf16().collect()
}

macro_rules! module_acceptances {
    ($($name:ident: $value:literal);* $(;)?) => {
        $(
            #[test]
            fn $name() {
                let name = ModuleFileName::new(&ucs2($value)).unwrap();
                assert_eq!(name.as_str(), $value);
                assert_eq!(&name.abi_name()[..$value.len()], $value.as_bytes());
            }
        )*
    };
}

macro_rules! module_rejections {
    ($($name:ident: $value:literal);* $(;)?) => {
        $(
            #[test]
            fn $name() {
                assert!(ModuleFileName::new(&ucs2($value)).is_err(), "accepted {:?}", $value);
            }
        )*
    };
}

module_acceptances! {
    module_name_single_letter: "a";
    module_name_digits: "init123";
    module_name_upper_and_lower: "InitRAMFS";
    module_name_internal_dot: "initfs.v2";
    module_name_underscore: "init_fs";
    module_name_hyphen: "init-fs";
    module_name_leading_dot: ".hidden";
    module_name_consecutive_dots: "a..b";
}

#[test]
fn module_name_maximum_length() {
    let raw = ucs2(&"a".repeat(63));
    let name = ModuleFileName::new(&raw).unwrap();
    assert_eq!(name.as_str().len(), 63);
    assert_eq!(name.path().len(), 13 + 63 + 1);
    assert_eq!(name.abi_name()[63], 0);
}

#[test]
fn module_name_path_has_exact_prefix_and_nul() {
    let name = ModuleFileName::new(&ucs2("init.elf")).unwrap();
    let expected: Vec<u16> = "\\boot\\initfs\\init.elf\0".encode_utf16().collect();
    assert_eq!(name.path(), expected);
    assert_eq!(*name.path().last().unwrap(), 0);
}

#[test]
fn module_name_abi_array_is_zero_padded() {
    let name = ModuleFileName::new(&ucs2("abc")).unwrap();
    let mut expected = [0; 64];
    expected[..3].copy_from_slice(b"abc");
    assert_eq!(name.abi_name(), expected);
}

module_rejections! {
    module_name_rejects_empty: "";
    module_name_rejects_dot: ".";
    module_name_rejects_dot_dot: "..";
    module_name_rejects_trailing_dot: "init.";
    module_name_rejects_forward_slash: "boot/init";
    module_name_rejects_backslash: "boot\\init";
    module_name_rejects_colon: "boot:init";
    module_name_rejects_space: "init fs";
    module_name_rejects_tab: "init\tfs";
    module_name_rejects_asterisk: "init*";
    module_name_rejects_embedded_nul: "init\0fs";
}

#[test]
fn module_name_rejects_non_ascii() {
    assert!(ModuleFileName::new(&[0x0100]).is_err());
    assert!(ModuleFileName::new(&[0xFFFF]).is_err());
}

#[test]
fn module_name_rejects_64_characters() {
    assert!(ModuleFileName::new(&ucs2(&"a".repeat(64))).is_err());
}

fn program_header(
    p_type: u32,
    flags: u32,
    offset: u64,
    vaddr: u64,
    paddr: u64,
    filesz: u64,
    memsz: u64,
    align: u64,
) -> ProgramHeader {
    ProgramHeader {
        p_type,
        p_flags: flags,
        p_offset: offset,
        p_vaddr: vaddr,
        p_paddr: paddr,
        p_filesz: filesz,
        p_memsz: memsz,
        p_align: align,
    }
}

fn load(vaddr: u64, flags: u32, filesz: u64, memsz: u64) -> ProgramHeader {
    let offset = if vaddr >= KERNEL_VIRT_BASE {
        PAGE_SIZE + (vaddr - KERNEL_VIRT_BASE)
    } else {
        PAGE_SIZE
    };
    program_header(
        PT_LOAD, flags, offset, vaddr, vaddr, filesz, memsz, PAGE_SIZE,
    )
}

fn note() -> ProgramHeader {
    program_header(PT_NOTE, 0, 0, 0, 0, 0, 0, 0)
}

fn elf_image(entry: u64, headers: &[ProgramHeader]) -> Vec<u8> {
    let mut len = 0x2000;
    for header in headers {
        if header.p_offset <= 0x1_0000 && header.p_filesz <= 0x1_0000 {
            len = len.max((header.p_offset + header.p_filesz) as usize);
        }
    }
    len = len.max(64 + headers.len() * PROGRAM_HEADER_SIZE);
    let mut data = vec![0xA5; len];
    data[..64].fill(0);
    data[..4].copy_from_slice(b"\x7fELF");
    data[4] = 2;
    data[5] = 1;
    data[6] = EV_CURRENT as u8;
    put_u16(&mut data, 0x10, ET_EXEC);
    put_u16(&mut data, 0x12, EM_X86_64);
    put_u32(&mut data, 0x14, EV_CURRENT);
    put_u64(&mut data, 0x18, entry);
    put_u64(&mut data, 0x20, 64);
    put_u16(&mut data, 0x34, 64);
    put_u16(&mut data, 0x36, PROGRAM_HEADER_SIZE as u16);
    put_u16(&mut data, 0x38, headers.len() as u16);
    for (index, header) in headers.iter().enumerate() {
        let at = 64 + index * PROGRAM_HEADER_SIZE;
        put_u32(&mut data, at, header.p_type);
        put_u32(&mut data, at + 4, header.p_flags);
        put_u64(&mut data, at + 8, header.p_offset);
        put_u64(&mut data, at + 16, header.p_vaddr);
        put_u64(&mut data, at + 24, header.p_paddr);
        put_u64(&mut data, at + 32, header.p_filesz);
        put_u64(&mut data, at + 40, header.p_memsz);
        put_u64(&mut data, at + 48, header.p_align);
    }
    data
}

fn base_elf() -> Vec<u8> {
    elf_image(
        KERNEL_VIRT_BASE + 0x10,
        &[load(
            KERNEL_VIRT_BASE,
            PF_R | PF_X,
            PAGE_SIZE,
            2 * PAGE_SIZE,
        )],
    )
}

fn put_u16(data: &mut [u8], at: usize, value: u16) {
    data[at..at + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(data: &mut [u8], at: usize, value: u32) {
    data[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(data: &mut [u8], at: usize, value: u64) {
    data[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

fn put_ph_u64(data: &mut [u8], index: usize, at: usize, value: u64) {
    put_u64(data, 64 + index * PROGRAM_HEADER_SIZE + at, value);
}

#[test]
fn elf_accepts_minimal_kernel() {
    let info = parse_elf64(&base_elf()).unwrap();
    assert_eq!(info.entry, KERNEL_VIRT_BASE + 0x10);
    assert_eq!(info.segment_count, 1);
    assert_eq!(info.phys_base, KERNEL_PHYS);
    assert_eq!(info.phys_end, KERNEL_PHYS + 2 * PAGE_SIZE);
    assert_eq!(info.image_size(), 2 * PAGE_SIZE);
}

#[test]
fn elf_preserves_segment_metadata() {
    let info = parse_elf64(&base_elf()).unwrap();
    let segment = info.segments[0];
    assert_eq!(segment.phys_addr, KERNEL_PHYS);
    assert_eq!(segment.virt_addr, KERNEL_VIRT_BASE);
    assert_eq!(segment.file_size, PAGE_SIZE);
    assert_eq!(segment.mem_size, 2 * PAGE_SIZE);
    assert_eq!(segment.file_offset, PAGE_SIZE);
    assert_eq!(segment.flags, PF_R | PF_X);
}

#[test]
fn elf_reports_bss_tail() {
    let info = parse_elf64(&base_elf()).unwrap();
    assert_eq!(info.bss_range(), (KERNEL_VIRT_BASE + PAGE_SIZE, PAGE_SIZE));
}

#[test]
fn elf_reports_no_bss_tail() {
    let data = elf_image(
        KERNEL_VIRT_BASE,
        &[load(KERNEL_VIRT_BASE, PF_R | PF_X, PAGE_SIZE, PAGE_SIZE)],
    );
    let info = parse_elf64(&data).unwrap();
    assert_eq!(info.bss_range(), (0, 0));
}

#[test]
fn elf_accepts_unaligned_align_zero_and_one() {
    for align in [0, 1] {
        let mut header = load(KERNEL_VIRT_BASE, PF_R | PF_X, 1, 1);
        header.p_align = align;
        let data = elf_image(KERNEL_VIRT_BASE, &[header]);
        assert!(parse_elf64(&data).is_ok());
    }
}

#[test]
fn elf_ignores_non_load_headers() {
    let data = elf_image(
        KERNEL_VIRT_BASE,
        &[note(), load(KERNEL_VIRT_BASE, PF_R | PF_X, 1, 1), note()],
    );
    let info = parse_elf64(&data).unwrap();
    assert_eq!(info.segment_count, 1);
}

#[test]
fn elf_skips_empty_load_before_segment_validation() {
    let mut empty = load(KERNEL_VIRT_BASE, 0, u64::MAX, 0);
    empty.p_offset = 1;
    empty.p_align = 3;
    let data = elf_image(
        KERNEL_VIRT_BASE,
        &[empty, load(KERNEL_VIRT_BASE, PF_R | PF_X, 1, 1)],
    );
    assert_eq!(parse_elf64(&data).unwrap().segment_count, 1);
}

#[test]
fn elf_accepts_same_permissions_in_one_page() {
    let data = elf_image(
        KERNEL_VIRT_BASE,
        &[
            load(KERNEL_VIRT_BASE, PF_R | PF_X, 1, 1),
            load(KERNEL_VIRT_BASE + 1, PF_R | PF_X, 1, 1),
        ],
    );
    assert_eq!(parse_elf64(&data).unwrap().segment_count, 2);
}

#[test]
fn elf_accepts_permission_change_on_next_page() {
    let data = elf_image(
        KERNEL_VIRT_BASE,
        &[
            load(KERNEL_VIRT_BASE, PF_R | PF_X, PAGE_SIZE, PAGE_SIZE),
            load(KERNEL_VIRT_BASE + PAGE_SIZE, PF_R, 1, 1),
        ],
    );
    assert_eq!(parse_elf64(&data).unwrap().segment_count, 2);
}

#[test]
fn elf_accepts_pure_bss_final_segment() {
    let data = elf_image(
        KERNEL_VIRT_BASE,
        &[
            load(KERNEL_VIRT_BASE, PF_R | PF_X, PAGE_SIZE, PAGE_SIZE),
            load(KERNEL_VIRT_BASE + PAGE_SIZE, PF_R | PF_W, 0, PAGE_SIZE),
        ],
    );
    let info = parse_elf64(&data).unwrap();
    assert_eq!(info.segment_count, 2);
    assert_eq!(info.bss_range(), (KERNEL_VIRT_BASE + PAGE_SIZE, PAGE_SIZE));
}

#[test]
fn elf_accepts_exact_virtual_window() {
    let data = elf_image(
        KERNEL_VIRT_BASE,
        &[load(
            KERNEL_VIRT_BASE,
            PF_R | PF_X,
            1,
            MAX_KERNEL_IMAGE_SIZE,
        )],
    );
    assert!(parse_elf64(&data).is_ok());
}

#[test]
fn elf_accepts_exactly_16_load_segments() {
    let headers: Vec<_> = (0..16)
        .map(|index| {
            load(
                KERNEL_VIRT_BASE + index * PAGE_SIZE,
                if index % 2 == 0 { PF_R | PF_X } else { PF_R },
                1,
                1,
            )
        })
        .collect();
    let data = elf_image(KERNEL_VIRT_BASE, &headers);
    assert_eq!(parse_elf64(&data).unwrap().segment_count, 16);
}

#[test]
fn elf_rejects_truncated_header() {
    for len in [0, 4, 63] {
        assert!(parse_elf64(&vec![0; len]).is_err());
    }
}

macro_rules! elf_header_rejections {
    ($($name:ident, $offset:expr, $value:expr);* $(;)?) => {
        $(
            #[test]
            fn $name() {
                let mut data = base_elf();
                data[$offset] = $value;
                assert!(parse_elf64(&data).is_err());
            }
        )*
    };
}

elf_header_rejections! {
    elf_rejects_bad_magic, 0, 0;
    elf_rejects_wrong_class, 4, 1;
    elf_rejects_wrong_endianness, 5, 2;
    elf_rejects_wrong_ident_version, 6, 0;
}

#[test]
fn elf_rejects_dynamic_type() {
    let mut data = base_elf();
    put_u16(&mut data, 0x10, ET_DYN);
    assert!(parse_elf64(&data).is_err());
}

#[test]
fn elf_rejects_wrong_machine() {
    let mut data = base_elf();
    put_u16(&mut data, 0x12, 3);
    assert!(parse_elf64(&data).is_err());
}

#[test]
fn elf_rejects_wrong_file_version() {
    let mut data = base_elf();
    put_u32(&mut data, 0x14, 0);
    assert!(parse_elf64(&data).is_err());
}

#[test]
fn elf_rejects_wrong_header_size() {
    let mut data = base_elf();
    put_u16(&mut data, 0x34, 63);
    assert!(parse_elf64(&data).is_err());
}

#[test]
fn elf_rejects_wrong_program_header_size() {
    let mut data = base_elf();
    put_u16(&mut data, 0x36, PROGRAM_HEADER_SIZE as u16 - 1);
    assert!(parse_elf64(&data).is_err());
}

#[test]
fn elf_rejects_program_table_out_of_bounds() {
    let mut data = base_elf();
    put_u64(&mut data, 0x20, u64::MAX);
    assert!(parse_elf64(&data).is_err());
}

#[test]
fn elf_rejects_truncated_program_table() {
    let mut data = base_elf();
    data.truncate(64 + PROGRAM_HEADER_SIZE - 1);
    assert!(parse_elf64(&data).is_err());
}

#[test]
fn elf_rejects_zero_program_headers() {
    let mut data = base_elf();
    put_u16(&mut data, 0x38, 0);
    assert!(parse_elf64(&data).is_err());
}

#[test]
fn elf_rejects_more_than_16_program_headers() {
    let data = elf_image(KERNEL_VIRT_BASE, &[note(); 17]);
    assert!(parse_elf64(&data).is_err());
}

macro_rules! unsupported_elf_header_types {
    ($($name:ident: $p_type:expr);* $(;)?) => {
        $(
            #[test]
            fn $name() {
                let mut header = note();
                header.p_type = $p_type;
                let data = elf_image(KERNEL_VIRT_BASE, &[header, load(KERNEL_VIRT_BASE, PF_R | PF_X, 1, 1)]);
                assert!(parse_elf64(&data).is_err());
            }
        )*
    };
}

unsupported_elf_header_types! {
    elf_rejects_dynamic_header: PT_DYNAMIC;
    elf_rejects_interpreter_header: PT_INTERP;
    elf_rejects_tls_header: PT_TLS;
    elf_rejects_shlib_header: PT_SHLIB;
}

macro_rules! elf_entry_rejections {
    ($($name:ident: $entry:expr);* $(;)?) => {
        $(
            #[test]
            fn $name() {
                let data = elf_image($entry, &[load(KERNEL_VIRT_BASE, PF_R | PF_X, PAGE_SIZE, 2 * PAGE_SIZE)]);
                assert!(parse_elf64(&data).is_err());
            }
        )*
    };
}

elf_entry_rejections! {
    elf_rejects_entry_before_image: KERNEL_VIRT_BASE - 1;
    elf_rejects_entry_at_bss: KERNEL_VIRT_BASE + PAGE_SIZE;
    elf_rejects_entry_one_past_file: KERNEL_VIRT_BASE + PAGE_SIZE + 1;
    elf_rejects_entry_at_max_address: u64::MAX;
}

#[test]
fn elf_rejects_non_executable_segments() {
    let data = elf_image(
        KERNEL_VIRT_BASE,
        &[load(KERNEL_VIRT_BASE, PF_R, PAGE_SIZE, PAGE_SIZE)],
    );
    assert!(parse_elf64(&data).is_err());
}

#[test]
fn elf_rejects_only_empty_loads() {
    let data = elf_image(
        KERNEL_VIRT_BASE,
        &[load(KERNEL_VIRT_BASE, PF_R | PF_X, 0, 0)],
    );
    assert!(parse_elf64(&data).is_err());
}

#[test]
fn elf_rejects_file_size_larger_than_memory_size() {
    let data = elf_image(
        KERNEL_VIRT_BASE,
        &[load(KERNEL_VIRT_BASE, PF_R | PF_X, 2, 1)],
    );
    assert!(parse_elf64(&data).is_err());
}

#[test]
fn elf_rejects_virtual_address_overflow() {
    let mut header = load(KERNEL_VIRT_BASE, PF_R | PF_X, 1, PAGE_SIZE);
    header.p_vaddr = u64::MAX - PAGE_SIZE + 1;
    let data = elf_image(KERNEL_VIRT_BASE, &[header]);
    assert!(parse_elf64(&data).is_err());
}

#[test]
fn elf_rejects_file_range_overflow() {
    let mut header = load(KERNEL_VIRT_BASE, PF_R | PF_X, PAGE_SIZE, PAGE_SIZE);
    header.p_offset = u64::MAX;
    let data = elf_image(KERNEL_VIRT_BASE, &[header]);
    assert!(parse_elf64(&data).is_err());
}

#[test]
fn elf_rejects_file_range_out_of_bounds() {
    let mut header = load(KERNEL_VIRT_BASE, PF_R | PF_X, PAGE_SIZE, PAGE_SIZE);
    header.p_offset = 0x2_0000;
    let data = elf_image(KERNEL_VIRT_BASE, &[header]);
    assert!(parse_elf64(&data).is_err());
}

#[test]
fn elf_rejects_page_misalignment() {
    let mut data = base_elf();
    put_ph_u64(&mut data, 0, 8, 1);
    assert!(parse_elf64(&data).is_err());
}

#[test]
fn elf_rejects_non_power_of_two_alignment() {
    let mut data = base_elf();
    put_ph_u64(&mut data, 0, 48, 3);
    assert!(parse_elf64(&data).is_err());
}

#[test]
fn elf_rejects_explicit_alignment_mismatch() {
    let mut data = base_elf();
    put_ph_u64(&mut data, 0, 48, 2 * PAGE_SIZE);
    assert!(parse_elf64(&data).is_err());
}

#[test]
fn elf_rejects_unknown_segment_flags() {
    let data = elf_image(
        KERNEL_VIRT_BASE,
        &[load(KERNEL_VIRT_BASE, PF_R | PF_X | 8, 1, 1)],
    );
    assert!(parse_elf64(&data).is_err());
}

#[test]
fn elf_rejects_writable_executable_segment() {
    let data = elf_image(
        KERNEL_VIRT_BASE,
        &[load(KERNEL_VIRT_BASE, PF_R | PF_W | PF_X, 1, 1)],
    );
    assert!(parse_elf64(&data).is_err());
}

#[test]
fn elf_rejects_wrong_first_virtual_base() {
    let data = elf_image(
        KERNEL_VIRT_BASE + PAGE_SIZE,
        &[load(KERNEL_VIRT_BASE + PAGE_SIZE, PF_R | PF_X, 1, 1)],
    );
    assert!(parse_elf64(&data).is_err());
}

#[test]
fn elf_rejects_zero_physical_base() {
    let mut header = load(KERNEL_VIRT_BASE, PF_R | PF_X, 1, 1);
    header.p_paddr = 0;
    let data = elf_image(KERNEL_VIRT_BASE, &[header]);
    assert!(parse_elf64(&data).is_err());
}

#[test]
fn elf_rejects_unaligned_physical_base() {
    let mut header = load(KERNEL_VIRT_BASE, PF_R | PF_X, 1, 1);
    header.p_paddr = KERNEL_PHYS + 1;
    let data = elf_image(KERNEL_VIRT_BASE, &[header]);
    assert!(parse_elf64(&data).is_err());
}

#[test]
fn elf_rejects_unaligned_physical_near_virtual_base() {
    let mut header = load(KERNEL_VIRT_BASE, PF_R | PF_X, 1, 2 * PAGE_SIZE);
    header.p_paddr = KERNEL_VIRT_BASE - 1;
    let data = elf_image(KERNEL_VIRT_BASE, &[header]);
    assert!(parse_elf64(&data).is_err());
}

#[test]
fn elf_rejects_out_of_order_segments() {
    let data = elf_image(
        KERNEL_VIRT_BASE,
        &[
            load(KERNEL_VIRT_BASE, PF_R | PF_X, PAGE_SIZE, 2 * PAGE_SIZE),
            load(KERNEL_VIRT_BASE + PAGE_SIZE, PF_R, 1, 1),
        ],
    );
    assert!(parse_elf64(&data).is_err());
}

#[test]
fn elf_rejects_permission_change_within_page() {
    let data = elf_image(
        KERNEL_VIRT_BASE,
        &[
            load(KERNEL_VIRT_BASE, PF_R | PF_X, 1, 1),
            load(KERNEL_VIRT_BASE + 1, PF_R, 1, 1),
        ],
    );
    assert!(parse_elf64(&data).is_err());
}

#[test]
fn elf_rejects_virtual_window_overflow() {
    let data = elf_image(
        KERNEL_VIRT_BASE,
        &[load(
            KERNEL_VIRT_BASE,
            PF_R | PF_X,
            1,
            MAX_KERNEL_IMAGE_SIZE + 1,
        )],
    );
    assert!(parse_elf64(&data).is_err());
}

#[test]
fn elf_rejects_physical_virtual_layout_mismatch() {
    let mut second = load(KERNEL_VIRT_BASE + 2 * PAGE_SIZE, PF_R, 1, 1);
    second.p_paddr = KERNEL_PHYS + 3 * PAGE_SIZE;
    let data = elf_image(
        KERNEL_VIRT_BASE,
        &[
            load(KERNEL_VIRT_BASE, PF_R | PF_X, PAGE_SIZE, 2 * PAGE_SIZE),
            second,
        ],
    );
    assert!(parse_elf64(&data).is_err());
}

#[test]
fn elf_accepts_explicit_low_physical_addresses() {
    let mut header = load(KERNEL_VIRT_BASE, PF_R | PF_X, 1, 1);
    header.p_paddr = 0x18_0000;
    let info = parse_elf64(&elf_image(KERNEL_VIRT_BASE, &[header])).unwrap();
    assert_eq!(info.phys_base, 0x18_0000);
}

#[test]
fn elf_accepts_higher_half_physical_addresses() {
    let info = parse_elf64(&base_elf()).unwrap();
    assert_eq!(info.phys_base, KERNEL_PHYS);
}

#[test]
fn elf_flags_mask_matches_exported_policy_constants() {
    assert_eq!(PF_MASK, PF_R | PF_W | PF_X);
}
