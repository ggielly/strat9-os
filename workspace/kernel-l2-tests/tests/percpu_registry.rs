//! Host tests for the real x86_64 per-CPU registry.
//!
//! Every case includes its own module instance, so the production statics are
//! isolated and the tests are independent of execution order. Hardware-backed
//! current-CPU, GS, preemption, and local-TLB paths are deliberately not called.

use core::sync::atomic::Ordering;

mod arch {
    pub fn interrupts_enabled() -> bool {
        false
    }

    pub mod x86_64 {
        pub fn wrmsr(_msr: u32, _value: u64) {
            panic!("wrmsr shim must not be called by host registry tests");
        }

        pub mod tlb {
            pub fn flush_local_all() {
                panic!("flush_local_all shim must not be called by host registry tests");
            }
        }
    }
}

mod process {
    pub mod scheduler {
        pub fn maybe_preempt() {
            panic!("maybe_preempt shim must not be called by host registry tests");
        }
    }
}

macro_rules! registry_case {
    ($module:ident, $test:ident, $r:ident, $body:block) => {
        #[allow(dead_code)]
        #[path = "../../kernel/src/arch/x86_64/percpu.rs"]
        pub mod $module;

        #[test]
        fn $test() {
            use $module as $r;
            $body
        }
    };
}

registry_case!(case_01, fresh_registry_has_no_cpus, r, {
    assert_eq!(r::cpu_count(), 0);
    assert_eq!(r::get_cpu_count(), 0);
    assert_eq!(r::online_count(), 0);
    assert_eq!(r::cpu_index_by_apic(0), None);

    for index in 0..r::MAX_CPUS {
        assert!(!r::is_online(index));
        assert!(!r::tlb_ready(index));
        assert_eq!(r::apic_id_by_cpu_index(index), None);
        assert_eq!(r::kernel_stack_top(index), Some(0));
        assert_eq!(r::percpu()[index].signal_pending.load(Ordering::Acquire), 0);
    }
});

registry_case!(case_02, unknown_apic_cannot_be_onlined, r, {
    assert_eq!(r::mark_online_by_apic(0xfeed), None);
    assert_eq!(r::online_count(), 0);
    assert_eq!(r::cpu_index_by_apic(0xfeed), None);

    let mut out = [usize::MAX; 4];
    assert_eq!(r::online_cpu_indices(&mut out), 0);
    assert_eq!(out, [usize::MAX; 4]);
});

registry_case!(case_03, first_registration_uses_index_zero, r, {
    assert_eq!(r::register_cpu(0x42), Some(0));
    assert_eq!(r::cpu_count(), 1);
    assert_eq!(r::get_cpu_count(), 1);
    assert_eq!(r::cpu_index_by_apic(0x42), Some(0));
    assert_eq!(r::apic_id_by_cpu_index(0), Some(0x42));
    assert!(!r::is_online(0));
    assert_eq!(r::online_count(), 0);
    assert_eq!(r::kernel_stack_top(0), Some(0));
});

registry_case!(case_04, registrations_are_dense_and_preserve_apic_ids, r, {
    let apic_ids = [0, 7, 0x8000_0000, u32::MAX, 23];
    for (index, apic_id) in apic_ids.into_iter().enumerate() {
        assert_eq!(r::register_cpu(apic_id), Some(index));
    }

    assert_eq!(r::cpu_count(), apic_ids.len());
    for (index, apic_id) in apic_ids.into_iter().enumerate() {
        assert_eq!(r::cpu_index_by_apic(apic_id), Some(index));
        assert_eq!(r::apic_id_by_cpu_index(index), Some(apic_id));
        assert!(!r::is_online(index));
    }
});

registry_case!(case_05, registration_fills_all_slots, r, {
    for index in 0..r::MAX_CPUS {
        assert_eq!(r::register_cpu(100 + index as u32), Some(index));
    }

    assert_eq!(r::cpu_count(), r::MAX_CPUS);
    assert_eq!(r::register_cpu(999), None);
    assert_eq!(r::cpu_count(), r::MAX_CPUS);
    for index in 0..r::MAX_CPUS {
        assert_eq!(r::apic_id_by_cpu_index(index), Some(100 + index as u32));
    }
});

registry_case!(case_06, duplicate_apic_occupies_distinct_slots, r, {
    assert_eq!(r::register_cpu(7), Some(0));
    assert_eq!(r::register_cpu(7), Some(1));
    assert_eq!(r::cpu_count(), 2);
    assert_eq!(r::cpu_index_by_apic(7), Some(0));
    assert_eq!(r::apic_id_by_cpu_index(1), Some(7));

    assert_eq!(r::mark_online_by_apic(7), Some(0));
    assert!(r::is_online(0));
    assert!(!r::is_online(1));
    assert_eq!(r::online_count(), 1);
});

registry_case!(case_07, maximum_apic_id_round_trips, r, {
    assert_eq!(r::register_cpu(u32::MAX), Some(0));
    assert_eq!(r::cpu_index_by_apic(u32::MAX), Some(0));
    assert_eq!(r::apic_id_by_cpu_index(0), Some(u32::MAX));
    assert_eq!(r::mark_online_by_apic(u32::MAX), Some(0));
    assert!(r::is_online(0));
});

registry_case!(case_08, cleared_slot_is_not_reused, r, {
    assert_eq!(r::register_cpu(9), Some(0));
    assert_eq!(r::mark_online_by_apic(9), Some(0));
    r::clear_online(0);

    assert_eq!(r::register_cpu(10), Some(1));
    assert_eq!(r::cpu_count(), 2);
    assert_eq!(r::cpu_index_by_apic(9), Some(0));
    assert!(!r::is_online(0));
    assert!(!r::is_online(1));
});

registry_case!(
    case_09,
    concurrent_registration_assigns_unique_indices,
    r,
    {
        use std::{
            sync::{Arc, Barrier},
            thread,
        };

        const COUNT: usize = 8;
        let barrier = Arc::new(Barrier::new(COUNT));
        let handles: Vec<_> = (0..COUNT)
            .map(|offset| {
                let barrier = Arc::clone(&barrier);
                thread::spawn(move || {
                    barrier.wait();
                    r::register_cpu(0x100 + offset as u32)
                })
            })
            .collect();

        let mut indices: Vec<_> = handles
            .into_iter()
            .map(|handle| handle.join().unwrap().unwrap())
            .collect();
        indices.sort_unstable();
        assert_eq!(indices, (0..COUNT).collect::<Vec<_>>());
        assert_eq!(r::cpu_count(), COUNT);

        for offset in 0..COUNT {
            let apic_id = 0x100 + offset as u32;
            let index = r::cpu_index_by_apic(apic_id).unwrap();
            assert_eq!(r::apic_id_by_cpu_index(index), Some(apic_id));
        }
    }
);

registry_case!(case_10, mark_online_publishes_matching_cpu, r, {
    assert_eq!(r::register_cpu(0x42), Some(0));
    assert_eq!(r::mark_online_by_apic(0x42), Some(0));
    assert!(r::is_online(0));
    assert!(r::percpu()[0].online());
    assert_eq!(r::online_count(), 1);
    assert!(!r::tlb_ready(0));
});

registry_case!(case_11, mark_online_is_idempotent, r, {
    assert_eq!(r::register_cpu(3), Some(0));
    assert_eq!(r::mark_online_by_apic(3), Some(0));
    assert_eq!(r::mark_online_by_apic(3), Some(0));
    assert_eq!(r::mark_online_by_apic(3), Some(0));
    assert_eq!(r::online_count(), 1);
});

registry_case!(case_12, online_count_tracks_sparse_cpus, r, {
    for apic_id in 10..14 {
        r::register_cpu(apic_id);
    }
    assert_eq!(r::mark_online_by_apic(11), Some(1));
    assert_eq!(r::mark_online_by_apic(13), Some(3));
    assert_eq!(r::online_count(), 2);

    let mut out = [usize::MAX; 4];
    assert_eq!(r::online_cpu_indices(&mut out), 2);
    assert_eq!(&out[..2], &[1, 3]);
});

registry_case!(case_13, clear_online_revokes_only_target, r, {
    for apic_id in 20..23 {
        r::register_cpu(apic_id);
        r::mark_online_by_apic(apic_id);
    }
    assert_eq!(r::online_count(), 3);

    r::clear_online(1);
    assert!(!r::is_online(1));
    assert!(!r::percpu()[1].online());
    assert!(r::is_online(0));
    assert!(r::is_online(2));
    assert_eq!(r::online_count(), 2);

    let mut out = [usize::MAX; 3];
    assert_eq!(r::online_cpu_indices(&mut out), 2);
    assert_eq!(&out[..2], &[0, 2]);
});

registry_case!(case_14, clear_online_is_idempotent_and_reversible, r, {
    r::register_cpu(5);
    r::mark_online_by_apic(5);
    r::clear_online(0);
    r::clear_online(0);
    assert!(!r::is_online(0));
    assert_eq!(r::online_count(), 0);

    assert_eq!(r::mark_online_by_apic(5), Some(0));
    assert!(r::is_online(0));
    assert_eq!(r::online_count(), 1);
});

registry_case!(case_15, clear_absent_and_out_of_range_are_noops, r, {
    r::register_cpu(1);
    r::mark_online_by_apic(1);

    r::clear_online(1);
    r::clear_online(r::MAX_CPUS);
    r::clear_online(usize::MAX);

    assert!(r::is_online(0));
    assert_eq!(r::online_count(), 1);
    assert!(!r::percpu()[1].online());
});

registry_case!(case_16, online_queries_reject_out_of_range_indices, r, {
    r::register_cpu(1);
    r::mark_online_by_apic(1);

    assert!(!r::is_online(r::MAX_CPUS));
    assert!(!r::is_online(usize::MAX));
    assert!(r::is_online(0));
    assert_eq!(r::online_count(), 1);
});

registry_case!(case_17, highest_cpu_index_can_be_onlined, r, {
    for index in 0..r::MAX_CPUS {
        r::register_cpu(1000 + index as u32);
    }
    let last = r::MAX_CPUS - 1;
    let apic_id = 1000 + last as u32;

    assert_eq!(r::mark_online_by_apic(apic_id), Some(last));
    assert!(r::is_online(last));
    assert!(!r::is_online(last - 1));
    assert_eq!(r::online_count(), 1);

    let mut out = [0; 1];
    assert_eq!(r::online_cpu_indices(&mut out), 1);
    assert_eq!(out, [last]);
});

registry_case!(case_18, online_count_reaches_thirty_two, r, {
    for index in 0..r::MAX_CPUS {
        let apic_id = 2000 + index as u32;
        r::register_cpu(apic_id);
        r::mark_online_by_apic(apic_id);
    }

    assert_eq!(r::online_count(), r::MAX_CPUS);
    for index in 0..r::MAX_CPUS {
        assert!(r::is_online(index));
    }
});

registry_case!(case_19, online_cpu_indices_sorts_sparse_mask, r, {
    for apic_id in 30..35 {
        r::register_cpu(apic_id);
    }
    for apic_id in [34, 31, 33] {
        r::mark_online_by_apic(apic_id);
    }

    let mut out = [usize::MAX; 5];
    assert_eq!(r::online_cpu_indices(&mut out), 3);
    assert_eq!(&out[..3], &[1, 3, 4]);
    assert_eq!(out[3], usize::MAX);
});

registry_case!(case_20, online_cpu_indices_returns_zero_when_none, r, {
    r::register_cpu(1);
    r::register_cpu(2);

    let mut out = [usize::MAX; 4];
    assert_eq!(r::online_cpu_indices(&mut out), 0);
    assert_eq!(out, [usize::MAX; 4]);
});

registry_case!(case_21, online_cpu_indices_accepts_empty_buffer, r, {
    r::register_cpu(1);
    r::mark_online_by_apic(1);

    assert_eq!(r::online_cpu_indices(&mut []), 0);
    assert_eq!(r::online_count(), 1);
});

registry_case!(case_22, online_cpu_indices_exact_buffer, r, {
    for apic_id in 40..45 {
        r::register_cpu(apic_id);
    }
    for apic_id in [40, 42, 44] {
        r::mark_online_by_apic(apic_id);
    }

    let mut out = [usize::MAX; 3];
    assert_eq!(r::online_cpu_indices(&mut out), 3);
    assert_eq!(out, [0, 2, 4]);
});

registry_case!(case_23, online_cpu_indices_truncates_without_overrun, r, {
    for apic_id in 50..55 {
        r::register_cpu(apic_id);
        r::mark_online_by_apic(apic_id);
    }

    let mut out = [usize::MAX; 2];
    assert_eq!(r::online_cpu_indices(&mut out), 2);
    assert_eq!(out, [0, 1]);
    assert_eq!(r::online_count(), 5);
});

registry_case!(
    case_24,
    online_cpu_indices_leaves_large_buffer_tail_untouched,
    r,
    {
        for apic_id in 60..63 {
            r::register_cpu(apic_id);
        }
        r::mark_online_by_apic(61);
        r::mark_online_by_apic(62);

        let mut out = [usize::MAX; 6];
        assert_eq!(r::online_cpu_indices(&mut out), 2);
        assert_eq!(out, [1, 2, usize::MAX, usize::MAX, usize::MAX, usize::MAX]);
    }
);

registry_case!(case_25, online_cpu_indices_lists_all_cpus, r, {
    for index in 0..r::MAX_CPUS {
        let apic_id = 3000 + index as u32;
        r::register_cpu(apic_id);
        r::mark_online_by_apic(apic_id);
    }

    let mut out = [0; r::MAX_CPUS];
    assert_eq!(r::online_cpu_indices(&mut out), r::MAX_CPUS);
    for index in 0..r::MAX_CPUS {
        assert_eq!(out[index], index);
    }
});

registry_case!(case_26, cpu_lookup_ignores_unknown_apic, r, {
    r::register_cpu(0x1234);
    assert_eq!(r::cpu_index_by_apic(0x1234), Some(0));
    assert_eq!(r::cpu_index_by_apic(0x1235), None);
    assert_eq!(r::cpu_index_by_apic(0), None);
    assert_eq!(r::cpu_index_by_apic(u32::MAX), None);
});

registry_case!(
    case_27,
    apic_lookup_rejects_absent_and_out_of_range_slots,
    r,
    {
        assert_eq!(r::apic_id_by_cpu_index(0), None);
        assert_eq!(r::apic_id_by_cpu_index(r::MAX_CPUS - 1), None);
        assert_eq!(r::apic_id_by_cpu_index(r::MAX_CPUS), None);
        assert_eq!(r::apic_id_by_cpu_index(usize::MAX), None);
    }
);

registry_case!(case_28, lookup_survives_online_state_changes, r, {
    r::register_cpu(0x77);
    r::mark_online_by_apic(0x77);
    r::clear_online(0);

    assert_eq!(r::cpu_index_by_apic(0x77), Some(0));
    assert_eq!(r::apic_id_by_cpu_index(0), Some(0x77));
    assert_eq!(r::cpu_count(), 1);
    assert!(!r::is_online(0));
});

registry_case!(case_29, apic_id_zero_is_valid, r, {
    assert_eq!(r::cpu_index_by_apic(0), None);
    assert_eq!(r::register_cpu(0), Some(0));
    assert_eq!(r::cpu_index_by_apic(0), Some(0));
    assert_eq!(r::apic_id_by_cpu_index(0), Some(0));
    assert_eq!(r::mark_online_by_apic(0), Some(0));
    assert!(r::is_online(0));
});

registry_case!(case_30, stack_top_defaults_to_zero, r, {
    for index in 0..r::MAX_CPUS {
        assert_eq!(r::kernel_stack_top(index), Some(0));
    }
});

registry_case!(case_31, stack_top_round_trips_without_registration, r, {
    let stack_top = 0xffff_8000_1234_5678;
    r::set_kernel_stack_top(7, stack_top);

    assert_eq!(r::kernel_stack_top(7), Some(stack_top));
    assert_eq!(r::apic_id_by_cpu_index(7), None);
    assert_eq!(r::kernel_stack_top(6), Some(0));
});

registry_case!(case_32, stack_top_overwrite_replaces_previous, r, {
    r::set_kernel_stack_top(0, 11);
    r::set_kernel_stack_top(0, 22);
    assert_eq!(r::kernel_stack_top(0), Some(22));
});

registry_case!(case_33, stack_top_slots_are_independent, r, {
    r::set_kernel_stack_top(0, 0x1111);
    r::set_kernel_stack_top(r::MAX_CPUS - 1, 0x2222);

    assert_eq!(r::kernel_stack_top(0), Some(0x1111));
    assert_eq!(r::kernel_stack_top(r::MAX_CPUS - 1), Some(0x2222));
    assert_eq!(r::kernel_stack_top(1), Some(0));
});

registry_case!(case_34, stack_top_accepts_zero_and_max, r, {
    r::set_kernel_stack_top(2, u64::MAX);
    assert_eq!(r::kernel_stack_top(2), Some(u64::MAX));

    r::set_kernel_stack_top(2, 0);
    assert_eq!(r::kernel_stack_top(2), Some(0));
});

registry_case!(case_35, stack_top_out_of_range_set_is_ignored, r, {
    r::set_kernel_stack_top(0, 123);
    r::set_kernel_stack_top(r::MAX_CPUS, u64::MAX);
    r::set_kernel_stack_top(usize::MAX, u64::MAX);

    assert_eq!(r::kernel_stack_top(0), Some(123));
    assert_eq!(r::kernel_stack_top(r::MAX_CPUS), None);
    assert_eq!(r::kernel_stack_top(usize::MAX), None);
});

registry_case!(case_36, tlb_ready_false_for_absent_and_out_of_range, r, {
    for index in 0..r::MAX_CPUS {
        assert!(!r::tlb_ready(index));
    }
    assert!(!r::tlb_ready(r::MAX_CPUS));
    assert!(!r::tlb_ready(usize::MAX));
});

registry_case!(case_37, tlb_ready_false_for_registered_offline_cpu, r, {
    r::register_cpu(1);
    assert!(!r::tlb_ready(0));
});

registry_case!(case_38, tlb_ready_false_for_online_cpu, r, {
    r::register_cpu(1);
    r::mark_online_by_apic(1);
    assert!(r::is_online(0));
    assert!(!r::tlb_ready(0));
});

registry_case!(case_39, tlb_ready_false_after_online_revoked, r, {
    r::register_cpu(1);
    r::mark_online_by_apic(1);
    r::clear_online(0);
    assert!(!r::tlb_ready(0));
});

registry_case!(case_40, signal_set_encodes_tagged_task_id, r, {
    let task_id = 0x1234_5678_9abc;
    r::set_signal_pending_for_cpu(2, task_id);

    let word = r::percpu()[2].signal_pending.load(Ordering::Acquire);
    assert_eq!(word, (task_id << 1) | 1);
    assert_eq!(word & 1, 1);
    assert_eq!(word >> 1, task_id);
});

registry_case!(case_41, signal_set_task_zero_uses_valid_tag, r, {
    r::set_signal_pending_for_cpu(0, 0);

    let word = r::percpu()[0].signal_pending.load(Ordering::Acquire);
    assert_eq!(word, 1);
    assert_eq!(word & 1, 1);
    assert_eq!(word >> 1, 0);
});

registry_case!(
    case_42,
    signal_set_largest_representable_task_id_round_trips,
    r,
    {
        let task_id = u64::MAX >> 1;
        r::set_signal_pending_for_cpu(0, task_id);

        let word = r::percpu()[0].signal_pending.load(Ordering::Acquire);
        assert_eq!(word, u64::MAX);
        assert_eq!(word >> 1, task_id);
    }
);

registry_case!(case_43, signal_set_overwrites_previous_task, r, {
    r::set_signal_pending_for_cpu(1, 10);
    r::set_signal_pending_for_cpu(1, 20);
    assert_eq!(r::percpu()[1].signal_pending.load(Ordering::Acquire), 41);
});

registry_case!(case_44, signal_slots_are_independent, r, {
    r::set_signal_pending_for_cpu(0, 10);
    r::set_signal_pending_for_cpu(1, 20);

    assert_eq!(r::percpu()[0].signal_pending.load(Ordering::Acquire), 21);
    assert_eq!(r::percpu()[1].signal_pending.load(Ordering::Acquire), 41);
    assert_eq!(r::percpu()[2].signal_pending.load(Ordering::Acquire), 0);
});

registry_case!(case_45, signal_set_out_of_range_is_ignored, r, {
    r::set_signal_pending_for_cpu(0, 30);
    r::set_signal_pending_for_cpu(r::MAX_CPUS, 40);
    r::set_signal_pending_for_cpu(usize::MAX, 50);

    assert_eq!(r::percpu()[0].signal_pending.load(Ordering::Acquire), 61);
    for index in 1..r::MAX_CPUS {
        assert_eq!(r::percpu()[index].signal_pending.load(Ordering::Acquire), 0);
    }
});

registry_case!(case_46, signal_set_does_not_require_registration, r, {
    let index = r::MAX_CPUS - 1;
    r::set_signal_pending_for_cpu(index, 0x55);

    assert_eq!(r::apic_id_by_cpu_index(index), None);
    assert_eq!(
        r::percpu()[index].signal_pending.load(Ordering::Acquire),
        0xab
    );
});

registry_case!(case_47, clear_signal_hint_removes_only_matching_task, r, {
    r::set_signal_pending_for_cpu(0, 7);
    r::set_signal_pending_for_cpu(1, 7);
    r::set_signal_pending_for_cpu(2, 8);

    r::clear_signal_hint_for_task(7);
    r::clear_signal_hint_for_task(7);

    assert_eq!(r::percpu()[0].signal_pending.load(Ordering::Acquire), 0);
    assert_eq!(r::percpu()[1].signal_pending.load(Ordering::Acquire), 0);
    assert_eq!(r::percpu()[2].signal_pending.load(Ordering::Acquire), 17);
});

registry_case!(case_48, clear_signal_hint_scans_unregistered_slots, r, {
    let index = r::MAX_CPUS - 1;
    r::set_signal_pending_for_cpu(index, 55);
    assert_eq!(r::apic_id_by_cpu_index(index), None);

    r::clear_signal_hint_for_task(55);
    assert_eq!(r::percpu()[index].signal_pending.load(Ordering::Acquire), 0);
});

registry_case!(case_49, clear_signal_hint_preserves_untagged_raw_word, r, {
    let task_id = 41_u64;
    let untagged = task_id << 1;
    r::percpu()[0]
        .signal_pending
        .store(untagged, Ordering::Release);

    r::clear_signal_hint_for_task(task_id);
    assert_eq!(
        r::percpu()[0].signal_pending.load(Ordering::Acquire),
        untagged
    );
});

registry_case!(case_50, signal_hint_can_be_cleared_and_rearmed, r, {
    r::set_signal_pending_for_cpu(0, 1);
    r::clear_signal_hint_for_task(1);
    assert_eq!(r::percpu()[0].signal_pending.load(Ordering::Acquire), 0);

    r::set_signal_pending_for_cpu(0, 2);
    assert_eq!(r::percpu()[0].signal_pending.load(Ordering::Acquire), 5);
});

registry_case!(case_51, mixed_registry_state_remains_consistent, r, {
    for apic_id in [70, 71, 72, 73] {
        r::register_cpu(apic_id);
    }
    r::mark_online_by_apic(71);
    r::mark_online_by_apic(73);
    r::set_kernel_stack_top(3, 0xabcd);
    r::set_signal_pending_for_cpu(3, 99);

    let mut out = [usize::MAX; 4];
    assert_eq!(r::online_cpu_indices(&mut out), 2);
    assert_eq!(&out[..2], &[1, 3]);
    assert_eq!(r::kernel_stack_top(3), Some(0xabcd));
    assert_eq!(r::percpu()[3].signal_pending.load(Ordering::Acquire), 199);

    r::clear_online(1);
    r::clear_signal_hint_for_task(99);
    assert_eq!(r::online_count(), 1);
    assert_eq!(r::online_cpu_indices(&mut out), 1);
    assert_eq!(out[0], 3);
    assert_eq!(r::cpu_index_by_apic(71), Some(1));
    assert_eq!(r::apic_id_by_cpu_index(3), Some(73));
    assert_eq!(r::kernel_stack_top(3), Some(0xabcd));
    assert_eq!(r::percpu()[3].signal_pending.load(Ordering::Acquire), 0);
});
