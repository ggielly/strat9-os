//! Host tests for the real kernel sampling profiler included verbatim.
//!
//! Deterministic shims replace per-CPU state, scheduler ticks/current task and
//! page translation. Rings are global, so every test serializes on `TEST_LOCK`
//! and resets the profiler before and after.

extern crate alloc;

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};

mod arch {
    pub mod percpu {
        use core::cell::Cell;

        pub const MAX_CPUS: usize = 32;

        thread_local! {
            static CURRENT_CPU: Cell<usize> = const { Cell::new(0) };
        }

        pub fn current_cpu_index() -> usize {
            CURRENT_CPU.with(Cell::get)
        }

        pub fn cpu_index_from_gs() -> Option<usize> {
            let cpu = current_cpu_index();
            (cpu < MAX_CPUS).then_some(cpu)
        }

        pub fn set_cpu(cpu: usize) {
            CURRENT_CPU.with(|current| current.set(cpu));
        }
    }
}

mod memory {
    pub mod paging {
        use crate::phys::PhysAddr;
        use x86_64::VirtAddr;

        /// Tests never exercise the kernel reader through this shim; the pure
        /// unwind path takes an injected closure instead.
        pub fn translate(_addr: VirtAddr) -> Option<PhysAddr> {
            None
        }
    }

    pub fn phys_to_virt(phys: u64) -> u64 {
        phys
    }
}

mod phys {
    #[derive(Clone, Copy)]
    pub struct PhysAddr(pub u64);

    impl PhysAddr {
        pub const fn as_u64(self) -> u64 {
            self.0
        }
    }
}

mod process {
    use std::sync::Arc;

    pub struct SyncUnsafeCell<T>(std::cell::UnsafeCell<T>);

    unsafe impl<T> Sync for SyncUnsafeCell<T> {}

    impl<T> SyncUnsafeCell<T> {
        pub const fn new(value: T) -> Self {
            Self(std::cell::UnsafeCell::new(value))
        }

        pub fn get(&self) -> *mut T {
            self.0.get()
        }
    }

    pub struct AddressSpace {
        pub cr3: u64,
    }

    impl AddressSpace {
        pub fn cr3(&self) -> crate::phys::PhysAddr {
            crate::phys::PhysAddr(self.cr3)
        }
    }

    pub struct Process {
        pub address_space: SyncUnsafeCell<Arc<AddressSpace>>,
    }

    pub struct Task {
        pub pid: u32,
        pub tid: u32,
        pub process: Arc<Process>,
    }

    impl Task {
        pub fn new(pid: u32, tid: u32, cr3: u64) -> Self {
            Self {
                pid,
                tid,
                process: Arc::new(Process {
                    address_space: SyncUnsafeCell::new(Arc::new(AddressSpace { cr3 })),
                }),
            }
        }
    }

    pub mod scheduler {
        use super::Task;
        use core::cell::Cell;
        use std::sync::Arc;

        thread_local! {
            static TICKS: Cell<u64> = const { Cell::new(0) };
            static TASK: std::cell::RefCell<Option<Arc<Task>>> =
                std::cell::RefCell::new(None);
        }

        pub fn ticks() -> u64 {
            TICKS.with(Cell::get)
        }

        pub fn set_ticks(ticks: u64) {
            TICKS.with(|current| current.set(ticks));
        }

        pub fn current_task_clone_try() -> Option<Arc<Task>> {
            TASK.with(|task| task.borrow().clone())
        }

        pub fn set_task(task: Option<Arc<Task>>) {
            TASK.with(|slot| *slot.borrow_mut() = task);
        }
    }
}

mod sync {
    use std::sync::{Mutex, MutexGuard};

    thread_local! {
        static CONTENDED: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
    }

    pub fn set_contended(contended: bool) {
        CONTENDED.with(|flag| flag.set(contended));
    }

    /// Host-only lock preserving the kernel API without touching interrupts.
    pub struct SpinLock<T>(Mutex<T>);

    impl<T> SpinLock<T> {
        pub const fn new(value: T) -> Self {
            Self(Mutex::new(value))
        }

        pub fn try_lock(&self) -> Option<MutexGuard<'_, T>> {
            if CONTENDED.with(core::cell::Cell::get) {
                return None;
            }
            self.0.try_lock().ok()
        }
    }
}

mod syscall {
    #[repr(C)]
    pub struct SyscallFrame {
        pub rbp: u64,
        pub iret_rip: u64,
        pub iret_cs: u64,
        pub iret_rsp: u64,
    }

    impl SyscallFrame {
        pub fn new(rbp: u64, rip: u64, cs: u64, rsp: u64) -> Self {
            Self {
                rbp,
                iret_rip: rip,
                iret_cs: cs,
                iret_rsp: rsp,
            }
        }
    }
}

#[path = "../../kernel/src/profiling/mod.rs"]
mod profiling;

use profiling::{build_stack, Sample, MAX_FRAMES, RING_CAPACITY};

static TEST_LOCK: Mutex<()> = Mutex::new(());

const KERNEL_LEAF: u64 = 0xffff_ffff_8000_1000;
const KERNEL_RSP: u64 = 0xffff_8000_000f_0000;
const KERNEL_RBP: u64 = 0xffff_8000_0010_0000;
const RETURN_BASE: u64 = 0xffff_ffff_8000_2000;

fn reset() {
    sync::set_contended(false);
    profiling::stop();
    profiling::clear();
    profiling::start(1);
    profiling::stop();
    arch::percpu::set_cpu(0);
    process::scheduler::set_ticks(0);
    process::scheduler::set_task(None);
}

fn with_state(body: impl FnOnce()) {
    let _guard = TEST_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    reset();
    body();
    reset();
}

fn sample(rip: u64, cpu: u16, pid: u32, tid: u32) -> Sample {
    let mut sample = Sample::EMPTY;
    sample.rip = rip;
    sample.cpu = cpu;
    sample.pid = pid;
    sample.tid = tid;
    sample.depth = 1;
    sample.frames[0] = rip;
    sample
}

fn push_frame(map: &mut BTreeMap<u64, u64>, rbp: u64, next_rbp: u64, ret: u64) {
    map.insert(rbp, next_rbp);
    map.insert(rbp + 8, ret);
}

fn unwind(rbp: u64, map: &BTreeMap<u64, u64>) -> ([u64; MAX_FRAMES], u8) {
    let mut reads = Vec::new();
    let result = build_stack(KERNEL_LEAF, KERNEL_RSP, rbp, false, &mut |addr| {
        reads.push(addr);
        map.get(&addr).copied()
    });
    result
}

// ---------------------------------------------------------------------------
// Constants and address classification
// ---------------------------------------------------------------------------

#[test]
fn max_frames_is_sixteen() {
    assert_eq!(MAX_FRAMES, 16);
}

#[test]
fn ring_capacity_is_2048() {
    assert_eq!(RING_CAPACITY, 2048);
}

#[test]
fn kernel_address_accepts_hhdm_base() {
    assert!(profiling::is_kernel_address(0xffff_8000_0000_0000));
}

#[test]
fn kernel_address_accepts_kernel_text() {
    assert!(profiling::is_kernel_address(0xffff_ffff_8000_0000));
}

#[test]
fn kernel_address_rejects_user_space() {
    assert!(!profiling::is_kernel_address(0x0000_7fff_ffff_ffff));
    assert!(!profiling::is_kernel_address(0x0000_0000_4000_0000));
    assert!(!profiling::is_kernel_address(0));
}

#[test]
fn kernel_address_rejects_just_below_hhdm() {
    assert!(!profiling::is_kernel_address(0xffff_7fff_ffff_ffff));
}

#[test]
fn kernel_address_accepts_top_of_canonical() {
    assert!(profiling::is_kernel_address(0xffff_ffff_ffff_ffff));
}

#[test]
fn kernel_address_rejects_noncanonical_high() {
    assert!(!profiling::is_kernel_address(0xfffe_ffff_ffff_ffff));
}

#[test]
fn sample_stack_respects_depth() {
    let mut sample = Sample::EMPTY;
    sample.frames[0] = 1;
    sample.frames[1] = 2;
    sample.depth = 2;
    assert_eq!(sample.stack(), &[1, 2]);
}

#[test]
fn sample_stack_clamps_oversized_depth() {
    let mut sample = Sample::EMPTY;
    sample.depth = 200;
    assert_eq!(sample.stack().len(), MAX_FRAMES);
}

// ---------------------------------------------------------------------------
// build_stack
// ---------------------------------------------------------------------------

#[test]
fn user_sample_records_leaf_only() {
    let mut calls = 0;
    let (frames, depth) = build_stack(0x4000_0000, 0x7fff_0000, 0x7fff_1000, true, &mut |_| {
        calls += 1;
        Some(0xffff_ffff_8000_0000)
    });
    assert_eq!(calls, 0);
    assert_eq!(depth, 1);
    assert_eq!(frames[0], 0x4000_0000);
}

#[test]
fn user_sample_ignores_bogus_frame_pointer() {
    let (frames, depth) = build_stack(0x1234, 0, 0xdead_beef, true, &mut |_| None);
    assert_eq!(depth, 1);
    assert_eq!(frames[0], 0x1234);
}

#[test]
fn kernel_null_rip_yields_empty_stack() {
    let (_, depth) = build_stack(0, KERNEL_RSP, KERNEL_RBP, false, &mut |_| None);
    assert_eq!(depth, 0);
}

#[test]
fn kernel_user_rip_yields_empty_stack() {
    let (_, depth) = build_stack(0x4000_0000, KERNEL_RSP, KERNEL_RBP, false, &mut |_| None);
    assert_eq!(depth, 0);
}

#[test]
fn kernel_leaf_without_readable_rbp_stops_at_one() {
    let map = BTreeMap::new();
    let (frames, depth) = unwind(0x7fff_0000, &map);
    assert_eq!(depth, 1);
    assert_eq!(frames[0], KERNEL_LEAF);
}

#[test]
fn kernel_unwind_walks_three_frames() {
    let mut map = BTreeMap::new();
    push_frame(&mut map, KERNEL_RBP, KERNEL_RBP + 0x20, RETURN_BASE);
    push_frame(
        &mut map,
        KERNEL_RBP + 0x20,
        KERNEL_RBP + 0x40,
        RETURN_BASE + 0x10,
    );
    let (frames, depth) = unwind(KERNEL_RBP, &map);
    assert_eq!(depth, 3);
    assert_eq!(
        frames,
        [
            KERNEL_LEAF,
            RETURN_BASE,
            RETURN_BASE + 0x10,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        ]
    );
}

#[test]
fn kernel_unwind_stops_on_nonascending_frame_pointer() {
    let mut map = BTreeMap::new();
    push_frame(&mut map, KERNEL_RBP, KERNEL_RBP, RETURN_BASE);
    let (_, depth) = unwind(KERNEL_RBP, &map);
    assert_eq!(depth, 1);
}

#[test]
fn kernel_unwind_stops_on_descending_frame_pointer() {
    let mut map = BTreeMap::new();
    push_frame(&mut map, KERNEL_RBP, KERNEL_RBP - 0x10, RETURN_BASE);
    let (_, depth) = unwind(KERNEL_RBP, &map);
    assert_eq!(depth, 1);
}

#[test]
fn kernel_unwind_stops_on_unaligned_frame_pointer() {
    let mut map = BTreeMap::new();
    push_frame(&mut map, KERNEL_RBP, KERNEL_RBP + 0x11, RETURN_BASE);
    let (_, depth) = unwind(KERNEL_RBP, &map);
    assert_eq!(depth, 1);
}

#[test]
fn kernel_unwind_stops_on_non_kernel_return_address() {
    let mut map = BTreeMap::new();
    push_frame(&mut map, KERNEL_RBP, KERNEL_RBP + 0x20, 0x4000_0000);
    let (_, depth) = unwind(KERNEL_RBP, &map);
    assert_eq!(depth, 1);
}

#[test]
fn kernel_unwind_stops_on_oversized_delta() {
    let mut map = BTreeMap::new();
    push_frame(
        &mut map,
        KERNEL_RBP,
        KERNEL_RBP + 64 * 1024 + 8,
        RETURN_BASE,
    );
    let (_, depth) = unwind(KERNEL_RBP, &map);
    assert_eq!(depth, 1);
}

#[test]
fn kernel_unwind_accepts_exact_max_delta() {
    let mut map = BTreeMap::new();
    push_frame(&mut map, KERNEL_RBP, KERNEL_RBP + 64 * 1024, RETURN_BASE);
    let (_, depth) = unwind(KERNEL_RBP, &map);
    assert_eq!(depth, 2);
}

#[test]
fn kernel_unwind_stops_on_duplicate_return_address() {
    let mut map = BTreeMap::new();
    push_frame(&mut map, KERNEL_RBP, KERNEL_RBP + 0x20, RETURN_BASE);
    push_frame(&mut map, KERNEL_RBP + 0x20, KERNEL_RBP + 0x40, RETURN_BASE);
    let (_, depth) = unwind(KERNEL_RBP, &map);
    assert_eq!(depth, 2);
}

#[test]
fn kernel_unwind_stops_when_return_equals_leaf() {
    let mut map = BTreeMap::new();
    push_frame(&mut map, KERNEL_RBP, KERNEL_RBP + 0x20, KERNEL_LEAF);
    let (_, depth) = unwind(KERNEL_RBP, &map);
    assert_eq!(depth, 1);
}

#[test]
fn kernel_unwind_stops_when_rbp_below_rsp() {
    let (_, depth) = build_stack(
        KERNEL_LEAF,
        KERNEL_RBP + 0x100,
        KERNEL_RBP,
        false,
        &mut |_| Some(0),
    );
    assert_eq!(depth, 1);
}

#[test]
fn kernel_unwind_stops_when_next_rbp_below_rsp() {
    let mut map = BTreeMap::new();
    push_frame(&mut map, KERNEL_RBP, KERNEL_RSP - 0x10, RETURN_BASE);
    let (_, depth) = unwind(KERNEL_RBP, &map);
    assert_eq!(depth, 1);
}

#[test]
fn kernel_unwind_truncates_at_max_depth() {
    let mut map = BTreeMap::new();
    let mut rbp = KERNEL_RBP;
    for i in 0..20u64 {
        push_frame(&mut map, rbp, rbp + 0x10, RETURN_BASE + i * 0x1000);
        rbp += 0x10;
    }
    let (_, depth) = unwind(KERNEL_RBP, &map);
    assert_eq!(depth as usize, MAX_FRAMES);
}

#[test]
fn kernel_unwind_reads_rbp_then_return_slot() {
    let mut map = BTreeMap::new();
    push_frame(&mut map, KERNEL_RBP, KERNEL_RBP + 0x20, RETURN_BASE);
    let mut reads = Vec::new();
    let _ = build_stack(KERNEL_LEAF, KERNEL_RSP, KERNEL_RBP, false, &mut |addr| {
        reads.push(addr);
        map.get(&addr).copied()
    });
    assert_eq!(reads, vec![KERNEL_RBP, KERNEL_RBP + 8, KERNEL_RBP + 0x20]);
}

#[test]
fn kernel_unwind_stops_when_next_rbp_unreadable() {
    let mut map = BTreeMap::new();
    map.insert(KERNEL_RBP, KERNEL_RBP + 0x20);
    map.insert(KERNEL_RBP + 0x20, 0);
    // The return slot of the first frame exists but the next rbp word is
    // missing, so the first read fails and only the leaf remains.
    let (_, depth) = unwind(KERNEL_RBP, &map);
    assert_eq!(depth, 1);
}

#[test]
fn kernel_unwind_zeroes_unused_frame_slots() {
    let mut map = BTreeMap::new();
    push_frame(&mut map, KERNEL_RBP, KERNEL_RBP + 0x20, RETURN_BASE);
    let (frames, _) = unwind(KERNEL_RBP, &map);
    assert!(frames[2..].iter().all(|frame| *frame == 0));
}

#[test]
fn kernel_unwind_rejects_non_kernel_rbp() {
    let mut map = BTreeMap::new();
    push_frame(&mut map, 0x7fff_0000, 0x7fff_1000, RETURN_BASE);
    let (_, depth) = unwind(0x7fff_0000, &map);
    assert_eq!(depth, 1);
}

// ---------------------------------------------------------------------------
// Rings, recording, observation
// ---------------------------------------------------------------------------

#[test]
fn record_then_snapshot_returns_sample() {
    with_state(|| {
        profiling::record(sample(0x1111, 0, 1, 2));
        let snap = profiling::snapshot();
        assert_eq!(snap.len(), 1);
        assert_eq!(snap[0].rip, 0x1111);
    });
}

#[test]
fn record_ignores_out_of_range_cpu() {
    with_state(|| {
        let mut bad = sample(0x1111, 0, 0, 0);
        bad.cpu = 999;
        profiling::record(bad);
        assert!(profiling::snapshot().is_empty());
        assert_eq!(profiling::stats().dropped, 0);
    });
}

#[test]
fn ring_wrap_keeps_newest_samples() {
    with_state(|| {
        for i in 0..(RING_CAPACITY as u64 + 52) {
            profiling::record(sample(i, 0, 0, 0));
        }
        let snap = profiling::snapshot();
        assert_eq!(snap.len(), RING_CAPACITY);
        assert_eq!(snap[0].rip, 52);
        assert_eq!(snap[snap.len() - 1].rip, RING_CAPACITY as u64 + 51);
    });
}

#[test]
fn stats_stored_counts_every_push() {
    with_state(|| {
        for i in 0..10 {
            profiling::record(sample(i, 0, 0, 0));
        }
        assert_eq!(profiling::stats().stored, 10);
    });
}

#[test]
fn contention_drops_and_counts() {
    with_state(|| {
        sync::set_contended(true);
        profiling::record(sample(0x1111, 0, 0, 0));
        sync::set_contended(false);
        assert!(profiling::snapshot().is_empty());
        assert_eq!(profiling::stats().dropped, 1);
        assert_eq!(profiling::stats().stored, 0);
    });
}

#[test]
fn dropped_counter_is_per_cpu() {
    with_state(|| {
        sync::set_contended(true);
        profiling::record(sample(0x1, 1, 0, 0));
        profiling::record(sample(0x2, 3, 0, 0));
        sync::set_contended(false);
        assert_eq!(profiling::stats().dropped, 2);
    });
}

#[test]
fn snapshot_orders_by_cpu_then_time() {
    with_state(|| {
        profiling::record(sample(0x30, 1, 0, 0));
        profiling::record(sample(0x10, 0, 0, 0));
        profiling::record(sample(0x11, 0, 0, 0));
        let rips: Vec<u64> = profiling::snapshot().iter().map(|s| s.rip).collect();
        assert_eq!(rips, vec![0x10, 0x11, 0x30]);
    });
}

#[test]
fn snapshot_limit_caps_per_cpu() {
    with_state(|| {
        for i in 0..5 {
            profiling::record(sample(i, 0, 0, 0));
            profiling::record(sample(0x100 + i, 1, 0, 0));
        }
        let snap = profiling::snapshot_limit(2);
        assert_eq!(snap.len(), 4);
        assert_eq!(snap[0].rip, 3);
        assert_eq!(snap[2].rip, 0x103);
    });
}

#[test]
fn snapshot_cpu_isolates_one_cpu() {
    with_state(|| {
        profiling::record(sample(0x10, 0, 0, 0));
        profiling::record(sample(0x20, 1, 0, 0));
        let cpu1 = profiling::snapshot_cpu(1, 8);
        assert_eq!(cpu1.len(), 1);
        assert_eq!(cpu1[0].rip, 0x20);
        assert!(profiling::snapshot_cpu(99, 8).is_empty());
    });
}

#[test]
fn clear_resets_rings_and_counters() {
    with_state(|| {
        profiling::record(sample(0x1, 0, 0, 0));
        sync::set_contended(true);
        profiling::record(sample(0x2, 0, 0, 0));
        sync::set_contended(false);
        profiling::clear();
        assert!(profiling::snapshot().is_empty());
        assert_eq!(profiling::stats(), profiling::Stats::default());
    });
}

#[test]
fn folded_aggregates_identical_stacks() {
    with_state(|| {
        profiling::record(sample(0xaa, 0, 0, 0));
        profiling::record(sample(0xaa, 0, 0, 0));
        profiling::record(sample(0xbb, 0, 0, 0));
        let folded = profiling::folded();
        assert_eq!(folded.get(&vec![0xaa]), Some(&2));
        assert_eq!(folded.get(&vec![0xbb]), Some(&1));
    });
}

#[test]
fn folded_text_has_expected_format() {
    with_state(|| {
        let mut s = sample(0xaa, 1, 2, 3);
        s.depth = 2;
        s.frames[0] = 0xaa;
        s.frames[1] = 0xbb;
        profiling::record(s);
        let lines = profiling::folded_text(10);
        assert_eq!(lines, vec!["root;cpu=1;pid=2;tid=3;0xaa;0xbb 1"]);
    });
}

#[test]
fn folded_text_orders_by_descending_count() {
    with_state(|| {
        profiling::record(sample(0xaa, 0, 0, 0));
        profiling::record(sample(0xbb, 0, 0, 0));
        profiling::record(sample(0xbb, 0, 0, 0));
        let lines = profiling::folded_text(10);
        assert!(lines[0].ends_with(" 2"));
        assert!(lines[1].ends_with(" 1"));
    });
}

#[test]
fn folded_text_honours_line_limit() {
    with_state(|| {
        for rip in 0..5 {
            profiling::record(sample(rip, 0, 0, 0));
        }
        assert_eq!(profiling::folded_text(3).len(), 3);
    });
}

// ---------------------------------------------------------------------------
// Start/stop/interval and interrupt entry
// ---------------------------------------------------------------------------

#[test]
fn profiler_is_disabled_by_default() {
    with_state(|| {
        assert!(!profiling::enabled());
        assert_eq!(profiling::interval(), 1);
    });
}

#[test]
fn start_enables_and_sets_interval() {
    with_state(|| {
        profiling::start(25);
        assert!(profiling::enabled());
        assert_eq!(profiling::interval(), 25);
    });
}

#[test]
fn start_clamps_zero_interval_to_one() {
    with_state(|| {
        profiling::start(0);
        assert_eq!(profiling::interval(), 1);
    });
}

#[test]
fn stop_disables_but_keeps_samples() {
    with_state(|| {
        profiling::start(1);
        profiling::record(sample(0x1, 0, 0, 0));
        profiling::stop();
        assert!(!profiling::enabled());
        assert_eq!(profiling::snapshot().len(), 1);
    });
}

#[test]
fn interrupt_hook_records_nothing_when_disabled() {
    with_state(|| {
        process::scheduler::set_ticks(1);
        let frame = syscall::SyscallFrame::new(0, 0x4000, 0x33, 0x7fff);
        profiling::record_from_interrupt(&frame);
        assert!(profiling::snapshot().is_empty());
    });
}

#[test]
fn interrupt_hook_records_ring3_leaf() {
    with_state(|| {
        arch::percpu::set_cpu(2);
        process::scheduler::set_ticks(10);
        process::scheduler::set_task(Some(Arc::new(process::Task::new(7, 8, 0x123000))));
        profiling::start(1);
        let frame = syscall::SyscallFrame::new(0x7fff_1000, 0x4000_1234, 0x33, 0x7fff_2000);
        profiling::record_from_interrupt(&frame);
        let snap = profiling::snapshot();
        assert_eq!(snap.len(), 1);
        let s = snap[0];
        assert_eq!(s.cpu, 2);
        assert_eq!(s.pid, 7);
        assert_eq!(s.tid, 8);
        assert_eq!(s.cr3, 0x123000);
        assert_eq!(s.rip, 0x4000_1234);
        assert_eq!(s.rsp, 0x7fff_2000);
        assert_eq!(s.rbp, 0x7fff_1000);
        assert_eq!(s.ticks, 10);
        assert_eq!(s.depth, 1);
        assert_eq!(s.frames[0], 0x4000_1234);
    });
}

#[test]
fn interrupt_hook_without_task_uses_zero_identity() {
    with_state(|| {
        process::scheduler::set_ticks(1);
        profiling::start(1);
        let frame = syscall::SyscallFrame::new(0, 0x4000, 0x33, 0x7fff);
        profiling::record_from_interrupt(&frame);
        let s = profiling::snapshot()[0];
        assert_eq!((s.pid, s.tid, s.cr3), (0, 0, 0));
    });
}

#[test]
fn interrupt_hook_respects_interval() {
    with_state(|| {
        profiling::start(10);
        let frame = syscall::SyscallFrame::new(0, 0x4000, 0x33, 0x7fff);
        process::scheduler::set_ticks(15);
        profiling::record_from_interrupt(&frame);
        assert!(profiling::snapshot().is_empty());
        process::scheduler::set_ticks(20);
        profiling::record_from_interrupt(&frame);
        assert_eq!(profiling::snapshot().len(), 1);
    });
}

#[test]
fn interrupt_hook_interval_one_records_every_tick() {
    with_state(|| {
        profiling::start(1);
        let frame = syscall::SyscallFrame::new(0, 0x4000, 0x33, 0x7fff);
        for tick in 0..3 {
            process::scheduler::set_ticks(tick);
            profiling::record_from_interrupt(&frame);
        }
        assert_eq!(profiling::snapshot().len(), 3);
    });
}

#[test]
fn interrupt_hook_kernel_frame_records_captured_ticks() {
    with_state(|| {
        process::scheduler::set_ticks(4242);
        profiling::start(1);
        let frame = syscall::SyscallFrame::new(KERNEL_RBP, KERNEL_LEAF, 0x08, KERNEL_RSP);
        profiling::record_from_interrupt(&frame);
        let s = profiling::snapshot()[0];
        assert_eq!(s.ticks, 4242);
        assert_eq!(s.depth, 1);
        assert_eq!(s.frames[0], KERNEL_LEAF);
    });
}

#[test]
fn interrupt_hook_routes_to_current_cpu() {
    with_state(|| {
        arch::percpu::set_cpu(5);
        process::scheduler::set_ticks(1);
        profiling::start(1);
        let frame = syscall::SyscallFrame::new(0, 0x4000, 0x33, 0x7fff);
        profiling::record_from_interrupt(&frame);
        assert_eq!(profiling::snapshot()[0].cpu, 5);
    });
}

#[test]
fn interrupt_hook_out_of_range_cpu_records_nothing() {
    with_state(|| {
        arch::percpu::set_cpu(32);
        process::scheduler::set_ticks(1);
        profiling::start(1);
        let frame = syscall::SyscallFrame::new(0, 0x4000, 0x33, 0x7fff);
        profiling::record_from_interrupt(&frame);
        assert!(profiling::snapshot().is_empty());
    });
}

#[test]
fn kernel_ring3_detection_uses_cs_low_bits() {
    with_state(|| {
        profiling::start(1);
        let kernel_frame = syscall::SyscallFrame::new(KERNEL_RBP, 0x4000_0000, 0x08, KERNEL_RSP);
        profiling::record_from_interrupt(&kernel_frame);
        // CS=0x08 is Ring 0 but RIP is a user address, so the kernel branch
        // rejects the leaf and stores a depth-0 sample.
        let s = profiling::snapshot()[0];
        assert_eq!(s.depth, 0);
    });
}
