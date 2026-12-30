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
//! Workqueue primitive self-test.
//!
//! Runs only under `feature = "selftest"`.

use crate::{
    process::{add_task, workqueue::WorkQueue, Task, TaskPriority},
    sync::SpinLock,
};
use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicUsize, Ordering};

fn record(name: &str, ok: bool, passed: &mut usize, total: &mut usize) {
    *total += 1;
    if ok {
        *passed += 1;
    }
    crate::serial_println!(
        "[workqueue-test][ASSERT] {:<40} => {}",
        name,
        if ok { "PASS" } else { "FAIL" }
    );
}

fn run_workqueue_suite() -> bool {
    let mut passed = 0;
    let mut total = 0;

    let queue = match WorkQueue::new("workqueue-test-worker") {
        Ok(q) => q,
        Err(e) => {
            crate::serial_println!("[workqueue-test] FAIL: spawn worker: {}", e);
            return false;
        }
    };

    // FIFO order plus flush waiting for the delayed first job.
    let log: Arc<SpinLock<Vec<usize>>> = Arc::new(SpinLock::new(Vec::new()));
    for i in 0..5usize {
        let log = log.clone();
        if i == 0 {
            queue.queue(move || {
                for _ in 0..8 {
                    crate::process::yield_task();
                }
                log.lock().push(0);
            });
        } else {
            queue.queue(move || log.lock().push(i));
        }
    }
    queue.flush();
    let got = {
        let l = log.lock();
        l.clone()
    };
    record(
        "fifo order and flush waits",
        got.as_slice() == [0, 1, 2, 3, 4],
        &mut passed,
        &mut total,
    );

    // Queueing again after a flush still runs on the same worker.
    let after = Arc::new(AtomicUsize::new(0));
    let after_job = after.clone();
    let accepted = queue.queue(move || {
        after_job.fetch_add(1, Ordering::Release);
    });
    queue.flush();
    record(
        "queue after flush",
        accepted && after.load(Ordering::Acquire) == 1,
        &mut passed,
        &mut total,
    );

    // Dropping a queue with pending work must return without waiting.
    let drop_ok = match WorkQueue::new("workqueue-drop-worker") {
        Ok(second) => {
            for _ in 0..4 {
                second.queue(|| {});
            }
            drop(second);
            true
        }
        Err(e) => {
            crate::serial_println!("[workqueue-test] FAIL: spawn drop worker: {}", e);
            false
        }
    };
    record("drop does not hang", drop_ok, &mut passed, &mut total);

    drop(queue);
    let ok = passed == total;
    crate::serial_println!(
        "[workqueue-test][ASSERT] result: {}/{} scenarios PASS",
        passed,
        total
    );
    crate::serial_println!(
        "[workqueue-test][ASSERT] final : {}",
        if ok { "PASS" } else { "FAIL" }
    );
    ok
}

extern "C" fn workqueue_test_main() -> ! {
    crate::serial_println!("[workqueue-test][SETUP] task start");
    let _ = run_workqueue_suite();
    crate::serial_println!("[workqueue-test][CLEANUP] task done");
    crate::process::scheduler::exit_current_task(0);
}

pub fn create_workqueue_test_task() {
    if let Ok(task) =
        Task::new_kernel_task(workqueue_test_main, "workqueue-test", TaskPriority::Normal)
    {
        add_task(task);
    } else {
        crate::serial_println!("[workqueue-test][SETUP] failed to create task");
    }
}
