//! Host tests for the real kernel trace ring included verbatim.
//!
//! CPU identity and scheduler ticks are deterministic shims; no GS register,
//! serial device, or other hardware is accessed. Tests that touch trace globals
//! are serialized and reset the public mask, echo, and ring state.

extern crate alloc;

use core::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

mod arch {
    pub mod percpu {
        use core::cell::Cell;

        pub const MAX_CPUS: usize = 32;

        thread_local! {
            static CURRENT_CPU: Cell<usize> = const { Cell::new(0) };
        }

        pub fn cpu_index_from_gs() -> Option<usize> {
            let cpu = CURRENT_CPU.with(Cell::get);
            (cpu < MAX_CPUS).then_some(cpu)
        }

        pub fn set_cpu(cpu: usize) {
            CURRENT_CPU.with(|current| current.set(cpu));
        }
    }
}

mod process {
    #[derive(Clone, Copy)]
    pub struct TaskId(pub u64);

    impl TaskId {
        pub const fn as_u64(self) -> u64 {
            self.0
        }
    }

    pub struct Task {
        pub id: TaskId,
        pub pid: u32,
        pub tid: u32,
    }

    pub mod scheduler {
        use core::cell::Cell;

        thread_local! {
            static TICKS: Cell<u64> = const { Cell::new(0) };
        }

        pub fn ticks() -> u64 {
            TICKS.with(Cell::get)
        }

        pub fn set_ticks(ticks: u64) {
            TICKS.with(|current| current.set(ticks));
        }
    }
}

mod sync {
    use std::sync::{Mutex, MutexGuard};

    /// Host-only lock preserving the kernel API without touching interrupts.
    pub struct SpinLock<T>(Mutex<T>);

    impl<T> SpinLock<T> {
        pub const fn new(value: T) -> Self {
            Self(Mutex::new(value))
        }

        pub fn try_lock(&self) -> Option<MutexGuard<'_, T>> {
            self.0.try_lock().ok()
        }
    }
}

static SERIAL_PRINT_CALLS: AtomicUsize = AtomicUsize::new(0);

#[macro_export]
macro_rules! serial_println {
    ($($arg:tt)*) => {{
        $crate::SERIAL_PRINT_CALLS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        let _ = core::format_args!($($arg)*);
    }};
}

#[path = "../../kernel/src/trace/mod.rs"]
mod trace;

use process::{Task, TaskId};
use trace::{category, TraceEvent, TraceKind, TraceTaskCtx};

const CAPACITY: usize = 512;
static TEST_LOCK: Mutex<()> = Mutex::new(());

fn reset_state() {
    trace::set_mask(0);
    trace::set_serial_echo(false);
    trace::clear_all();
    arch::percpu::set_cpu(0);
    process::scheduler::set_ticks(0);
    SERIAL_PRINT_CALLS.store(0, Ordering::Relaxed);
}

fn with_state(body: impl FnOnce()) {
    let _guard = TEST_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    reset_state();
    body();
    reset_state();
}

fn emit(marker: u64) {
    trace::record(
        category::MEM_PF,
        TraceKind::MemPageFault,
        marker,
        TraceTaskCtx::empty(),
        marker,
        marker,
        marker,
        marker,
    );
}

fn markers(events: &[TraceEvent]) -> Vec<u64> {
    events.iter().map(|event| event.arg0).collect()
}

#[test]
fn memory_categories_are_contiguous_low_bits() {
    let bits = [
        category::MEM_PF,
        category::MEM_MAP,
        category::MEM_UNMAP,
        category::MEM_COW,
        category::MEM_COPY,
    ];
    assert_eq!(bits, [1 << 0, 1 << 1, 1 << 2, 1 << 3, 1 << 4]);
    assert_eq!(category::MEM_ALL, 0x1f);
    assert_eq!(
        bits.into_iter().fold(0, |all, bit| all | bit),
        category::MEM_ALL
    );
}

#[test]
fn ipc_categories_start_at_bit_eight() {
    let bits = [
        category::IPC_SEND,
        category::IPC_RECV,
        category::IPC_CALL,
        category::IPC_REPLY,
    ];
    assert_eq!(bits, [1 << 8, 1 << 9, 1 << 10, 1 << 11]);
    assert_eq!(category::IPC_ALL, 0x0f00);
    assert_eq!(
        bits.into_iter().fold(0, |all, bit| all | bit),
        category::IPC_ALL
    );
}

#[test]
fn scheduler_categories_start_at_bit_sixteen() {
    let bits = [
        category::SCHED_BLOCK,
        category::SCHED_WAKE,
        category::SCHED_SWITCH,
    ];
    assert_eq!(bits, [1 << 16, 1 << 17, 1 << 18]);
    assert_eq!(category::SCHED_ALL, 0x7_0000);
    assert_eq!(
        bits.into_iter().fold(0, |all, bit| all | bit),
        category::SCHED_ALL
    );
}

#[test]
fn syscall_categories_start_at_bit_twenty_four() {
    assert_eq!(category::SYSCALL_ENTER, 1 << 24);
    assert_eq!(category::SYSCALL_EXIT, 1 << 25);
    assert_eq!(category::SYSCALL_ALL, 0x0300_0000);
    assert_eq!(
        category::SYSCALL_ENTER | category::SYSCALL_EXIT,
        category::SYSCALL_ALL
    );
}

#[test]
fn irq_categories_start_at_bit_thirty_two() {
    assert_eq!(category::IRQ_ENTER, 1 << 32);
    assert_eq!(category::IRQ_EXIT, 1 << 33);
    assert_eq!(category::IRQ_ALL, 0x3_0000_0000);
    assert_eq!(category::IRQ_ENTER | category::IRQ_EXIT, category::IRQ_ALL);
}

#[test]
fn category_groups_do_not_overlap() {
    let groups = [
        category::MEM_ALL,
        category::IPC_ALL,
        category::SCHED_ALL,
        category::SYSCALL_ALL,
        category::IRQ_ALL,
    ];
    for (index, group) in groups.into_iter().enumerate() {
        for other in &groups[index + 1..] {
            assert_eq!(group & other, 0);
        }
    }
    assert_eq!(groups.into_iter().map(u64::count_ones).sum::<u32>(), 16);
}

#[test]
fn trace_kind_discriminants_are_stable() {
    let kinds = [
        TraceKind::Unknown,
        TraceKind::MemPageFault,
        TraceKind::MemMap,
        TraceKind::MemUnmap,
        TraceKind::MemCow,
        TraceKind::MemCopy,
        TraceKind::IpcSend,
        TraceKind::IpcRecv,
        TraceKind::IpcCall,
        TraceKind::IpcReply,
        TraceKind::SchedBlock,
        TraceKind::SchedWake,
        TraceKind::SchedSwitch,
        TraceKind::SyscallEnter,
        TraceKind::SyscallExit,
        TraceKind::IrqEnter,
        TraceKind::IrqExit,
    ];
    for (expected, kind) in kinds.into_iter().enumerate() {
        assert_eq!(kind as usize, expected);
        assert_eq!(kind as u16 as usize, expected);
    }
}

#[test]
fn kind_names_cover_memory_events() {
    for (kind, name) in [
        (TraceKind::MemPageFault, "mem_pf"),
        (TraceKind::MemMap, "mem_map"),
        (TraceKind::MemUnmap, "mem_unmap"),
        (TraceKind::MemCow, "mem_cow"),
        (TraceKind::MemCopy, "mem_copy"),
    ] {
        assert_eq!(trace::kind_name(kind as u16), name);
    }
}

#[test]
fn kind_names_cover_ipc_events() {
    for (kind, name) in [
        (TraceKind::IpcSend, "ipc_send"),
        (TraceKind::IpcRecv, "ipc_recv"),
        (TraceKind::IpcCall, "ipc_call"),
        (TraceKind::IpcReply, "ipc_reply"),
    ] {
        assert_eq!(trace::kind_name(kind as u16), name);
    }
}

#[test]
fn kind_names_cover_scheduler_events() {
    for (kind, name) in [
        (TraceKind::SchedBlock, "sched_block"),
        (TraceKind::SchedWake, "sched_wake"),
        (TraceKind::SchedSwitch, "sched_switch"),
    ] {
        assert_eq!(trace::kind_name(kind as u16), name);
    }
}

#[test]
fn kind_names_cover_syscall_and_irq_events() {
    for (kind, name) in [
        (TraceKind::SyscallEnter, "syscall_enter"),
        (TraceKind::SyscallExit, "syscall_exit"),
        (TraceKind::IrqEnter, "irq_enter"),
        (TraceKind::IrqExit, "irq_exit"),
    ] {
        assert_eq!(trace::kind_name(kind as u16), name);
    }
}

#[test]
fn kind_name_is_unknown_for_unrecognized_values() {
    assert_eq!(trace::kind_name(TraceKind::Unknown as u16), "unknown");
    assert_eq!(trace::kind_name(17), "unknown");
    assert_eq!(trace::kind_name(u16::MAX), "unknown");
}

#[test]
fn mask_human_describes_empty_and_complete_memory_masks() {
    assert_eq!(trace::mask_human(0), "none");
    assert_eq!(trace::mask_human(category::MEM_ALL), "mem:*");
    assert_eq!(
        trace::mask_human(category::MEM_ALL | category::IPC_ALL),
        "mem:*"
    );
    assert_eq!(trace::mask_human(u64::MAX), "mem:*");
}

#[test]
fn mask_human_describes_partial_and_non_memory_masks_as_custom() {
    assert_eq!(trace::mask_human(category::MEM_PF), "custom");
    assert_eq!(
        trace::mask_human(category::MEM_ALL & !category::MEM_COW),
        "custom"
    );
    assert_eq!(trace::mask_human(category::IPC_ALL), "custom");
    assert_eq!(trace::mask_human(1 << 63), "custom");
}

#[test]
fn set_mask_replaces_all_previous_bits() {
    with_state(|| {
        trace::set_mask(category::MEM_ALL | category::IRQ_ALL);
        trace::set_mask(category::IPC_SEND);
        assert_eq!(trace::mask(), category::IPC_SEND);
        assert!(trace::enabled(category::IPC_SEND));
        assert!(!trace::enabled(category::MEM_ALL));
    });
}

#[test]
fn enable_adds_bits_without_removing_existing_bits() {
    with_state(|| {
        trace::set_mask(category::MEM_PF);
        trace::enable(category::IPC_RECV | category::IRQ_EXIT);
        assert_eq!(
            trace::mask(),
            category::MEM_PF | category::IPC_RECV | category::IRQ_EXIT
        );
    });
}

#[test]
fn disable_removes_only_selected_bits() {
    with_state(|| {
        trace::set_mask(category::MEM_ALL | category::SCHED_ALL);
        trace::disable(category::MEM_MAP | category::SCHED_WAKE);
        assert_eq!(
            trace::mask(),
            (category::MEM_ALL & !category::MEM_MAP)
                | (category::SCHED_ALL & !category::SCHED_WAKE)
        );
    });
}

#[test]
fn enable_and_disable_are_idempotent() {
    with_state(|| {
        trace::set_mask(category::MEM_PF);
        trace::enable(0);
        trace::enable(category::MEM_PF);
        trace::disable(category::IPC_ALL);
        trace::disable(0);
        assert_eq!(trace::mask(), category::MEM_PF);
        trace::disable(category::MEM_PF);
        trace::disable(category::MEM_PF);
        assert_eq!(trace::mask(), 0);
    });
}

#[test]
fn enabled_matches_any_overlap_with_the_mask() {
    with_state(|| {
        trace::set_mask(category::MEM_PF | category::IPC_SEND);
        assert!(trace::enabled(category::MEM_ALL));
        assert!(trace::enabled(category::IPC_ALL));
        assert!(trace::enabled(category::MEM_COW | category::IPC_SEND));
        assert!(!trace::enabled(category::MEM_COW | category::IPC_REPLY));
        assert!(!trace::enabled(category::MEM_MAP));
        assert!(!trace::enabled(0));
    });
}

#[test]
fn unknown_category_bits_can_be_enabled_and_recorded() {
    with_state(|| {
        let custom = 1 << 63;
        trace::set_mask(custom);
        assert!(trace::enabled(custom));
        trace::record(
            custom,
            TraceKind::Unknown,
            7,
            TraceTaskCtx::empty(),
            8,
            9,
            10,
            11,
        );
        let events = trace::snapshot_all(1);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].category, custom);
    });
}

#[test]
fn empty_task_context_is_zeroed() {
    let ctx = TraceTaskCtx::empty();
    assert_eq!(ctx.task_id, 0);
    assert_eq!(ctx.pid, 0);
    assert_eq!(ctx.tid, 0);
    assert_eq!(ctx.cr3, 0);
}

#[test]
fn task_context_from_task_preserves_ids_and_zeroes_cr3() {
    let task = Task {
        id: TaskId(0x0123_4567_89ab_cdef),
        pid: 0x1020_3040,
        tid: 0x5060_7080,
    };
    let ctx = TraceTaskCtx::from_task(&task);
    assert_eq!(ctx.task_id, task.id.as_u64());
    assert_eq!(ctx.pid, task.pid);
    assert_eq!(ctx.tid, task.tid);
    assert_eq!(ctx.cr3, 0);
}

#[test]
fn empty_event_is_zeroed_with_unknown_kind() {
    let event = TraceEvent::EMPTY;
    assert_eq!(event.seq, 0);
    assert_eq!(event.ticks, 0);
    assert_eq!(event.cpu, 0);
    assert_eq!(event.kind, TraceKind::Unknown as u16);
    assert_eq!(event.category, 0);
    assert_eq!(event.flags, 0);
    assert_eq!(event.task_id, 0);
    assert_eq!(event.pid, 0);
    assert_eq!(event.tid, 0);
    assert_eq!(event.cr3, 0);
    assert_eq!(event.rip, 0);
    assert_eq!(event.vaddr, 0);
    assert_eq!(event.arg0, 0);
    assert_eq!(event.arg1, 0);
}

#[test]
fn disabled_category_record_is_filtered() {
    with_state(|| {
        trace::set_mask(category::MEM_MAP);
        emit(42);
        assert!(trace::snapshot_all(usize::MAX).is_empty());
        assert_eq!(trace::stats().stored, 0);
        assert_eq!(SERIAL_PRINT_CALLS.load(Ordering::Relaxed), 0);
    });
}

#[test]
fn zero_category_record_is_filtered_even_with_every_bit_enabled() {
    with_state(|| {
        trace::set_mask(u64::MAX);
        trace::record(0, TraceKind::Unknown, 1, TraceTaskCtx::empty(), 2, 3, 4, 5);
        assert!(trace::snapshot_all(usize::MAX).is_empty());
        assert_eq!(trace::stats().stored, 0);
    });
}

#[test]
fn partially_enabled_category_is_recorded_verbatim() {
    with_state(|| {
        let combined = category::MEM_PF | category::IPC_SEND | category::IRQ_ENTER;
        trace::set_mask(category::MEM_PF);
        trace::record(
            combined,
            TraceKind::IpcSend,
            0xa5,
            TraceTaskCtx::empty(),
            1,
            2,
            3,
            4,
        );
        let events = trace::snapshot_all(1);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].category, combined);
        assert_eq!(events[0].kind, TraceKind::IpcSend as u16);
    });
}

#[test]
fn record_preserves_every_event_field() {
    with_state(|| {
        arch::percpu::set_cpu(3);
        process::scheduler::set_ticks(0x1122_3344_5566_7788);
        let ctx = TraceTaskCtx {
            task_id: 0x0123_4567_89ab_cdef,
            pid: 0x1020_3040,
            tid: 0x5060_7080,
            cr3: 0x90a0_b0c0_d0e0_f000,
        };
        trace::set_mask(category::MEM_COW);
        trace::record(
            category::MEM_COW | category::IPC_REPLY,
            TraceKind::IpcReply,
            u64::MAX,
            ctx,
            0xffff_8000_1234_5678,
            0x0000_7fff_fedc_ba98,
            0xdead_beef_cafe_babe,
            0x0102_0304_0506_0708,
        );
        let events = trace::snapshot_all(1);
        assert_eq!(events.len(), 1);
        let event = events[0];
        assert!(event.seq > 0);
        assert_eq!(event.ticks, 0x1122_3344_5566_7788);
        assert_eq!(event.cpu, 3);
        assert_eq!(event.kind, TraceKind::IpcReply as u16);
        assert_eq!(event.category, category::MEM_COW | category::IPC_REPLY);
        assert_eq!(event.flags, u64::MAX);
        assert_eq!(event.task_id, ctx.task_id);
        assert_eq!(event.pid, ctx.pid);
        assert_eq!(event.tid, ctx.tid);
        assert_eq!(event.cr3, ctx.cr3);
        assert_eq!(event.rip, 0xffff_8000_1234_5678);
        assert_eq!(event.vaddr, 0x0000_7fff_fedc_ba98);
        assert_eq!(event.arg0, 0xdead_beef_cafe_babe);
        assert_eq!(event.arg1, 0x0102_0304_0506_0708);
    });
}

#[test]
fn scheduler_ticks_are_captured_for_each_record() {
    with_state(|| {
        trace::set_mask(category::MEM_PF);
        for (marker, ticks) in [(0, 10), (1, 20), (2, 10)] {
            process::scheduler::set_ticks(ticks);
            emit(marker);
        }
        let events = trace::snapshot_all(usize::MAX);
        assert_eq!(markers(&events), [0, 1, 2]);
        assert_eq!(
            events.iter().map(|event| event.ticks).collect::<Vec<_>>(),
            [10, 20, 10]
        );
        assert!(events[0].seq < events[1].seq);
        assert!(events[1].seq < events[2].seq);
    });
}

#[test]
fn nonzero_cpu_index_is_preserved() {
    with_state(|| {
        trace::set_mask(category::MEM_PF);
        arch::percpu::set_cpu(1);
        emit(7);
        let events = trace::snapshot_all(1);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].cpu, 1);
    });
}

#[test]
fn highest_cpu_index_is_usable() {
    with_state(|| {
        trace::set_mask(category::MEM_PF);
        arch::percpu::set_cpu(arch::percpu::MAX_CPUS - 1);
        emit(8);
        let events = trace::snapshot_all(1);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].cpu as usize, arch::percpu::MAX_CPUS - 1);
    });
}

#[test]
fn invalid_cpu_index_falls_back_to_cpu_zero() {
    with_state(|| {
        trace::set_mask(category::MEM_PF);
        arch::percpu::set_cpu(arch::percpu::MAX_CPUS);
        emit(9);
        let events = trace::snapshot_all(1);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].cpu, 0);
    });
}

#[test]
fn snapshot_of_empty_rings_is_empty_for_every_limit() {
    with_state(|| {
        assert!(trace::snapshot_all(0).is_empty());
        assert!(trace::snapshot_all(1).is_empty());
        assert!(trace::snapshot_all(usize::MAX).is_empty());
    });
}

#[test]
fn snapshot_limit_one_returns_the_newest_event() {
    with_state(|| {
        trace::set_mask(category::MEM_PF);
        for marker in 0..4 {
            emit(marker);
        }
        assert_eq!(markers(&trace::snapshot_all(1)), [3]);
    });
}

#[test]
fn snapshot_subset_returns_the_newest_events_in_order() {
    with_state(|| {
        trace::set_mask(category::MEM_PF);
        for marker in 0..6 {
            emit(marker);
        }
        assert_eq!(markers(&trace::snapshot_all(3)), [3, 4, 5]);
    });
}

#[test]
fn snapshot_exact_limit_returns_every_event() {
    with_state(|| {
        trace::set_mask(category::MEM_PF);
        for marker in 0..5 {
            emit(marker);
        }
        assert_eq!(markers(&trace::snapshot_all(5)), [0, 1, 2, 3, 4]);
    });
}

#[test]
fn snapshot_large_and_maximum_limits_return_every_event() {
    with_state(|| {
        trace::set_mask(category::MEM_PF);
        for marker in 0..5 {
            emit(marker);
        }
        assert_eq!(markers(&trace::snapshot_all(100)), [0, 1, 2, 3, 4]);
        assert_eq!(markers(&trace::snapshot_all(usize::MAX)), [0, 1, 2, 3, 4]);
    });
}

#[test]
fn ring_at_exact_capacity_retains_every_event() {
    with_state(|| {
        trace::set_mask(category::MEM_PF);
        for marker in 0..CAPACITY as u64 {
            emit(marker);
        }
        let events = trace::snapshot_all(usize::MAX);
        assert_eq!(events.len(), CAPACITY);
        assert_eq!(markers(&events), (0..CAPACITY as u64).collect::<Vec<_>>());
    });
}

#[test]
fn ring_one_past_capacity_discards_only_the_oldest_event() {
    with_state(|| {
        trace::set_mask(category::MEM_PF);
        for marker in 0..=CAPACITY as u64 {
            emit(marker);
        }
        let events = trace::snapshot_all(usize::MAX);
        assert_eq!(events.len(), CAPACITY);
        assert_eq!(markers(&events), (1..=CAPACITY as u64).collect::<Vec<_>>());
    });
}

#[test]
fn ring_after_multiple_wraps_retains_the_latest_window() {
    with_state(|| {
        trace::set_mask(category::MEM_PF);
        let count = CAPACITY * 2 + 17;
        for marker in 0..count as u64 {
            emit(marker);
        }
        let events = trace::snapshot_all(usize::MAX);
        assert_eq!(events.len(), CAPACITY);
        assert_eq!(
            markers(&events),
            ((count - CAPACITY) as u64..count as u64).collect::<Vec<_>>()
        );
    });
}

#[test]
fn wrapped_snapshot_limit_returns_the_latest_suffix() {
    with_state(|| {
        trace::set_mask(category::MEM_PF);
        for marker in 0..(CAPACITY + 5) as u64 {
            emit(marker);
        }
        assert_eq!(
            markers(&trace::snapshot_all(7)),
            (510..517).collect::<Vec<_>>()
        );
    });
}

#[test]
fn per_cpu_rings_do_not_evict_each_other() {
    with_state(|| {
        trace::set_mask(category::MEM_PF);
        arch::percpu::set_cpu(0);
        for marker in 0..(CAPACITY + 3) as u64 {
            emit(marker);
        }
        arch::percpu::set_cpu(1);
        for marker in 1_000..1_004 {
            emit(marker);
        }
        let events = trace::snapshot_all(usize::MAX);
        let cpu0 = events
            .iter()
            .filter(|event| event.cpu == 0)
            .map(|event| event.arg0)
            .collect::<Vec<_>>();
        let cpu1 = events
            .iter()
            .filter(|event| event.cpu == 1)
            .map(|event| event.arg0)
            .collect::<Vec<_>>();
        assert_eq!(cpu0, (3..CAPACITY as u64 + 3).collect::<Vec<_>>());
        assert_eq!(cpu1, [1_000, 1_001, 1_002, 1_003]);
    });
}

#[test]
fn snapshot_limit_is_applied_per_cpu_and_zero_means_one() {
    with_state(|| {
        trace::set_mask(category::MEM_PF);
        for marker in 0..3 {
            arch::percpu::set_cpu(0);
            emit(marker);
        }
        for marker in 10..14 {
            arch::percpu::set_cpu(1);
            emit(marker);
        }
        assert_eq!(markers(&trace::snapshot_all(0)), [2, 13]);
        assert_eq!(markers(&trace::snapshot_all(2)), [1, 2, 12, 13]);
        assert_eq!(trace::snapshot_all(usize::MAX).len(), 7);
    });
}

#[test]
fn snapshot_sorts_interleaved_cpu_events_by_sequence() {
    with_state(|| {
        trace::set_mask(category::MEM_PF);
        for (marker, cpu) in [(0, 0), (1, 1), (2, 0), (3, 2)] {
            arch::percpu::set_cpu(cpu);
            emit(marker);
        }
        let events = trace::snapshot_all(usize::MAX);
        assert_eq!(markers(&events), [0, 1, 2, 3]);
        assert_eq!(
            events.iter().map(|event| event.cpu).collect::<Vec<_>>(),
            [0, 1, 0, 2]
        );
        assert!(events[0].seq < events[1].seq);
        assert!(events[1].seq < events[2].seq);
        assert!(events[2].seq < events[3].seq);
    });
}

#[test]
fn stats_count_successful_records_without_drops() {
    with_state(|| {
        let dropped = trace::stats().dropped;
        trace::set_mask(category::MEM_PF);
        for marker in 0..3 {
            emit(marker);
        }
        let stats = trace::stats();
        assert_eq!(stats.stored, 3);
        assert_eq!(stats.dropped, dropped);
    });
}

#[test]
fn stats_aggregate_stored_events_across_cpus() {
    with_state(|| {
        let dropped = trace::stats().dropped;
        trace::set_mask(category::MEM_PF);
        for marker in 0..2 {
            arch::percpu::set_cpu(0);
            emit(marker);
        }
        for marker in 10..13 {
            arch::percpu::set_cpu(1);
            emit(marker);
        }
        let stats = trace::stats();
        assert_eq!(stats.stored, 5);
        assert_eq!(stats.dropped, dropped);
    });
}

#[test]
fn stats_stored_counts_beyond_ring_capacity() {
    with_state(|| {
        trace::set_mask(category::MEM_PF);
        for marker in 0..(CAPACITY + 9) as u64 {
            emit(marker);
        }
        assert_eq!(trace::stats().stored as usize, CAPACITY + 9);
        assert_eq!(trace::snapshot_all(usize::MAX).len(), CAPACITY);
    });
}

#[test]
fn clear_all_empties_rings_and_resets_stored_stats() {
    with_state(|| {
        let dropped = trace::stats().dropped;
        trace::set_mask(category::MEM_PF);
        emit(1);
        emit(2);
        assert_eq!(trace::stats().stored, 2);
        trace::clear_all();
        assert!(trace::snapshot_all(usize::MAX).is_empty());
        let stats = trace::stats();
        assert_eq!(stats.stored, 0);
        assert_eq!(stats.dropped, dropped);
    });
}

#[test]
fn clear_all_preserves_public_mask_and_echo_settings() {
    with_state(|| {
        let mask = category::MEM_PF | category::IPC_SEND;
        trace::set_mask(mask);
        trace::set_serial_echo(true);
        emit(1);
        trace::clear_all();
        assert_eq!(trace::mask(), mask);
        assert!(trace::serial_echo());
        assert!(trace::snapshot_all(usize::MAX).is_empty());
    });
}

#[test]
fn clear_all_is_idempotent_and_clears_every_cpu() {
    with_state(|| {
        trace::set_mask(category::MEM_PF);
        for (marker, cpu) in [(0, 0), (1, 1), (2, arch::percpu::MAX_CPUS - 1)] {
            arch::percpu::set_cpu(cpu);
            emit(marker);
        }
        assert_eq!(trace::stats().stored, 3);
        trace::clear_all();
        trace::clear_all();
        assert_eq!(trace::stats().stored, 0);
        assert!(trace::snapshot_all(usize::MAX).is_empty());
    });
}

#[test]
fn serial_echo_toggle_round_trips() {
    with_state(|| {
        assert!(!trace::serial_echo());
        trace::set_serial_echo(true);
        assert!(trace::serial_echo());
        trace::set_serial_echo(false);
        assert!(!trace::serial_echo());
        assert_eq!(SERIAL_PRINT_CALLS.load(Ordering::Relaxed), 0);
    });
}

#[test]
fn disabled_serial_echo_still_stores_without_printing() {
    with_state(|| {
        trace::set_mask(category::MEM_PF);
        emit(1);
        emit(2);
        assert_eq!(trace::snapshot_all(usize::MAX).len(), 2);
        assert_eq!(SERIAL_PRINT_CALLS.load(Ordering::Relaxed), 0);
    });
}

#[test]
fn enabled_serial_echo_prints_once_per_accepted_record() {
    with_state(|| {
        trace::set_mask(category::MEM_PF);
        trace::set_serial_echo(true);
        for marker in 0..3 {
            emit(marker);
        }
        assert_eq!(SERIAL_PRINT_CALLS.load(Ordering::Relaxed), 3);
        assert_eq!(trace::stats().stored, 3);
    });
}

#[test]
fn filtered_records_do_not_print_when_echo_is_enabled() {
    with_state(|| {
        trace::set_mask(category::MEM_MAP);
        trace::set_serial_echo(true);
        emit(1);
        assert_eq!(SERIAL_PRINT_CALLS.load(Ordering::Relaxed), 0);
        assert!(trace::snapshot_all(usize::MAX).is_empty());
    });
}

#[test]
fn serial_echo_can_be_toggled_between_records() {
    with_state(|| {
        trace::set_mask(category::MEM_PF);
        emit(0);
        trace::set_serial_echo(true);
        emit(1);
        trace::set_serial_echo(false);
        emit(2);
        assert_eq!(SERIAL_PRINT_CALLS.load(Ordering::Relaxed), 1);
        assert_eq!(markers(&trace::snapshot_all(usize::MAX)), [0, 1, 2]);
    });
}

#[test]
fn serial_echo_does_not_change_stored_event_fields() {
    with_state(|| {
        trace::set_mask(category::MEM_PF);
        trace::set_serial_echo(true);
        process::scheduler::set_ticks(99);
        trace::record(
            category::MEM_PF,
            TraceKind::MemPageFault,
            0x55,
            TraceTaskCtx {
                task_id: 7,
                pid: 8,
                tid: 9,
                cr3: 10,
            },
            11,
            12,
            13,
            14,
        );
        assert_eq!(SERIAL_PRINT_CALLS.load(Ordering::Relaxed), 1);
        let events = trace::snapshot_all(1);
        assert_eq!(events.len(), 1);
        let event = events[0];
        assert_eq!(event.ticks, 99);
        assert_eq!(event.flags, 0x55);
        assert_eq!(
            (event.task_id, event.pid, event.tid, event.cr3),
            (7, 8, 9, 10)
        );
        assert_eq!(
            (event.rip, event.vaddr, event.arg0, event.arg1),
            (11, 12, 13, 14)
        );
    });
}
