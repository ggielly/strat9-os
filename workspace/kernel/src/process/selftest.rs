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

//! Kernel self-test orchestrator.

use crate::{
    process::{add_task, get_all_tasks, scheduler::ticks, Task, TaskPriority},
    silo,
    syscall::error::SyscallError,
    vfs,
};
use alloc::vec::Vec;

/// Scale historical 100 Hz tick-count timeouts to the current `TIMER_HZ`.
const TICK_SCALE: u64 = crate::arch::timer::TIMER_HZ / 100;

/// Performs the wait task exit operation.
fn wait_task_exit(name: &'static str, timeout_ticks: u64) -> bool {
    let start = ticks();
    loop {
        let mut alive = true;
        if let Some(tasks) = get_all_tasks() {
            alive = tasks.iter().any(|t| {
                t.name == name
                    && t.get_state() != crate::process::task::TaskState::Dead
            });
        }
        if !alive {
            return true;
        }
        if ticks().saturating_sub(start) > timeout_ticks {
            crate::serial_println!("[selftest] FAIL: timeout waiting '{}'", name);
            return false;
        }
        crate::process::yield_task();
    }
}

/// Performs the wait until operation.
fn wait_until(timeout_ticks: u64, mut cond: impl FnMut() -> bool) -> bool {
    let start = ticks();
    loop {
        if cond() {
            return true;
        }
        if ticks().saturating_sub(start) > timeout_ticks {
            return false;
        }
        crate::process::yield_task();
    }
}

/// Reads initfs.
fn read_initfs(path: &str) -> Option<Vec<u8>> {
    let fd = vfs::open(path, vfs::OpenFlags::READ).ok()?;
    let data = vfs::read_all(fd).ok();
    let _ = vfs::close(fd);
    data
}

/// Performs the run strate lifecycle e2e operation.
fn run_strate_lifecycle_e2e() -> bool {
    crate::serial_println!("[selftest][strate] start");
    let ram = match read_initfs("/initfs/strate-fs-ramfs") {
        Some(v) => v,
        None => {
            crate::serial_println!("[selftest][strate] FAIL: missing /initfs/strate-fs-ramfs");
            return false;
        }
    };

    let sid = match silo::kernel_spawn_strate(&ram, Some("e2e-ram-a"), None) {
        Ok(id) => id,
        Err(e) => {
            crate::serial_println!("[selftest][strate] FAIL: spawn: {:?}", e);
            return false;
        }
    };
    crate::serial_println!("[selftest][strate] spawn ok: silo_id={}", sid);

    let mounted = wait_until(3_000 * TICK_SCALE, || {
        vfs::list_mounts()
            .iter()
            .any(|m| m == "/srv/strate-fs-ramfs/e2e-ram-a")
    });
    if !mounted {
        crate::serial_println!("[selftest][strate] FAIL: alias mount not observed");
        let _ = silo::kernel_stop_silo("e2e-ram-a", true);
        let _ = silo::kernel_destroy_silo("e2e-ram-a");
        return false;
    }
    crate::serial_println!("[selftest][strate] alias mount ok");

    match silo::kernel_spawn_strate(&ram, Some("e2e-ram-a"), None) {
        Err(SyscallError::AlreadyExists) => {
            crate::serial_println!("[selftest][strate] duplicate label protection ok")
        }
        other => {
            crate::serial_println!(
                "[selftest][strate] FAIL: duplicate label check: {:?}",
                other
            );
            let _ = silo::kernel_stop_silo("e2e-ram-a", true);
            let _ = silo::kernel_destroy_silo("e2e-ram-a");
            return false;
        }
    }

    if silo::kernel_rename_silo_label("e2e-ram-a", "e2e-ram-b").is_ok() {
        crate::serial_println!("[selftest][strate] FAIL: rename should fail while running");
        let _ = silo::kernel_stop_silo("e2e-ram-a", true);
        let _ = silo::kernel_destroy_silo("e2e-ram-a");
        return false;
    }

    if silo::kernel_stop_silo("e2e-ram-a", false).is_err() {
        crate::serial_println!("[selftest][strate] FAIL: stop");
        let _ = silo::kernel_stop_silo("e2e-ram-a", true);
        let _ = silo::kernel_destroy_silo("e2e-ram-a");
        return false;
    }
    if !wait_until(500 * TICK_SCALE, || {
        crate::process::scheduler::flush_deferred_silo_cleanups();
        silo::silo_detail_snapshot("e2e-ram-a")
            .map(|s| s.base.state == silo::SiloState::Stopped)
            .unwrap_or(false)
    }) {
        crate::serial_println!("[selftest][strate] FAIL: stop never completed");
        let _ = silo::kernel_stop_silo("e2e-ram-a", true);
        return false;
    }
    crate::serial_println!("[selftest][strate] stop ok");

    if silo::kernel_rename_silo_label("e2e-ram-a", "e2e-ram-b").is_err() {
        crate::serial_println!("[selftest][strate] FAIL: rename after stop");
        let _ = silo::kernel_destroy_silo("e2e-ram-a");
        return false;
    }
    crate::serial_println!("[selftest][strate] rename ok");

    if silo::kernel_destroy_silo("e2e-ram-b").is_err() {
        crate::serial_println!("[selftest][strate] FAIL: destroy");
        return false;
    }
    crate::serial_println!("[selftest][strate] destroy ok");
    true
}

/// Performs the selftest orchestrator operation.
extern "C" fn selftest_orchestrator() -> ! {
    crate::serial_println!("[selftest] orchestrator start");

    crate::process::demand_paging_test::create_demand_paging_test_task();
    let _ = wait_task_exit("demand-paging-test", 2_000 * TICK_SCALE);

    crate::process::scheduler_test::create_scheduler_test_task();
    let _ = wait_task_exit("scheduler-test", 6_000 * TICK_SCALE);

    crate::process::fork_test::create_fork_test_task();
    let _ = wait_task_exit("fork-test", 20_000 * TICK_SCALE);

    crate::process::linux_abi_test::create_linux_abi_test_task();
    let _ = wait_task_exit("linux-abi-test", 8_000 * TICK_SCALE);

    crate::process::posix_signal_test::create_posix_signal_test_task();
    let _ = wait_task_exit("posix-signal-test", 2_000 * TICK_SCALE);

    crate::ipc::test::create_ipc_test_tasks();
    let _ = wait_task_exit("ipc-sender", 2_000 * TICK_SCALE);
    let _ = wait_task_exit("ipc-recv", 2_000 * TICK_SCALE);

    crate::ipc::test::create_channel_test_tasks();
    let _ = wait_task_exit("chan-prod-1", 2_000 * TICK_SCALE);
    let _ = wait_task_exit("chan-prod-2", 2_000 * TICK_SCALE);
    let _ = wait_task_exit("chan-consumer", 3_000 * TICK_SCALE);

    crate::ipc::test::create_ipc_04_05_test_task();
    let _ = wait_task_exit("ipc-sem-poster", 2_000 * TICK_SCALE);
    let _ = wait_task_exit("ipc-04-05-test", 3_000 * TICK_SCALE);

    crate::ipc::v2::selftest::create_ipc_v2_test_task();
    let _ = wait_task_exit("ipc-v2-sender", 3_000 * TICK_SCALE);
    let _ = wait_task_exit("ipc-v2-test", 3_000 * TICK_SCALE);

    crate::process::vfs_stat_test::create_vfs_stat_test_task();
    let _ = wait_task_exit("vfs-stat-test", 3_000 * TICK_SCALE);

    crate::process::abi_layout_test::create_abi_layout_test_task();
    let _ = wait_task_exit("abi-layout-test", 2_000 * TICK_SCALE);

    crate::process::vfs_ops_test::create_vfs_ops_test_task();
    let _ = wait_task_exit("vfs-ops-test", 5_000 * TICK_SCALE);

    crate::process::process_id_test::create_process_id_test_task();
    let _ = wait_task_exit("proc-id-test", 2_000 * TICK_SCALE);

    crate::process::time_test::create_time_test_task();
    let _ = wait_task_exit("time-test", 15_000 * TICK_SCALE);

    crate::silo::silo_test::create_silo_test_task();
    let _ = wait_task_exit("silo-test", 8_000 * TICK_SCALE);

    crate::process::pipe_test::create_pipe_test_task();
    let _ = wait_task_exit("pipe-test", 3_000 * TICK_SCALE);

    crate::process::errno_test::create_errno_test_task();
    let _ = wait_task_exit("errno-test", 3_000 * TICK_SCALE);

    crate::process::workqueue_test::create_workqueue_test_task();
    let _ = wait_task_exit("workqueue-test", 3_000 * TICK_SCALE);

    //  Pure logic behind the shell tool and utility commands: the argument
    //  parsers, the grep line splitter, the NTP reply validator, the
    //  environment grammar and the shared output formatters.
    // Disabled: `shell/commands/util/selftest.rs` is not declared as a module
    // and tests helpers (`parse_grep_options`, `validate_ntp_response`,
    // `EnvOp`, `format_pci_address`, ...) that the current util/hw modules do
    // not define, so this call broke the whole `selftest` build. Re-enable
    // once that file and the util refactor it targets are reconciled.
    crate::serial_println!("[selftest] SKIP shell-util-test (orphaned test module)");

    let strate_ok = run_strate_lifecycle_e2e();
    if strate_ok {
        crate::serial_println!("[selftest][strate] PASS");
    } else {
        crate::serial_println!("[selftest][strate] FAIL");
    }

    crate::serial_println!("[selftest] orchestrator done");
    crate::process::scheduler::exit_current_task(0);
}

/// Creates selftest tasks.
pub fn create_selftest_tasks() {
    match Task::new_kernel_task(
        selftest_orchestrator,
        "selftest-orchestrator",
        TaskPriority::High,
    ) {
        Ok(task) => add_task(task),
        Err(_) => crate::serial_println!("[selftest] FAIL: failed to create orchestrator task"),
    }
}
