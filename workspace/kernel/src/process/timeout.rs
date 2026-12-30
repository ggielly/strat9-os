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

//! Task wake-timeout management backed by the per-CPU timer queue.

use super::Task;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicU64, Ordering};
use crate::timer_queue::{self, Handle};

static OVERFLOW_COUNT: AtomicU64 = AtomicU64::new(0);

fn wake_timeout_cb(arg: usize, deadline: u64) {
    let id = super::TaskId::from_u64(arg as u64);
    super::scheduler::wake_task_deadline(id, deadline);
}

fn itimer_real_cb(arg: usize, deadline: u64) {
    let id = super::TaskId::from_u64(arg as u64);
    let Some(task) = super::get_task_by_id(id) else {
        return;
    };
    if task.itimers.real.next_expiration_ns() != deadline {
        return;
    }
    let now = super::scheduler::now_ns();
    if task.itimers.real.check_expired(now) {
        if let Some(sig) = super::signal::Signal::from_u32(14) {
            task.pending_signals.add(sig);
        }
    }
    arm_itimer_real(&task);
}

pub fn migrate_task_timeout(task: &Arc<Task>, new_cpu: usize) -> bool {
    let deadline = task.wake_deadline_ns.load(Ordering::Acquire);
    if deadline == 0 {
        return false;
    }
    arm_on_cpu(task, new_cpu, deadline)
}

pub fn disarm_itimer_real(task: &Arc<Task>) {
    let raw = task.itimer_real_timer.swap(0, Ordering::AcqRel);
    if raw != 0 {
        timer_queue::cancel(Handle::unpack(raw));
    }
}

pub fn arm_itimer_real(task: &Arc<Task>) {
    let flags = crate::arch::save_flags_and_cli();
    disarm_itimer_real(task);
    let next = task.itimers.real.next_expiration_ns();
    if next != 0 {
        let cpu = crate::arch::percpu::current_cpu_index();
        if let Some(handle) = timer_queue::arm(
            cpu,
            next,
            0,
            itimer_real_cb,
            task.id.as_u64() as usize,
        ) {
            task.itimer_real_timer.store(handle.pack(), Ordering::Release);
            crate::process::scheduler::rearm_current_cpu();
        }
    }
    crate::arch::restore_flags(flags);
}

pub fn overflow_count() -> u64 {
    OVERFLOW_COUNT.load(Ordering::Relaxed)
}

pub fn arm(task: &Arc<Task>, deadline_ns: u64) -> bool {
    arm_on_cpu(task, crate::arch::percpu::current_cpu_index(), deadline_ns)
}

pub fn arm_on_cpu(task: &Arc<Task>, cpu: usize, deadline_ns: u64) -> bool {
    timer_queue::ensure_cpu(cpu);
    let flags = crate::arch::save_flags_and_cli();
    let ok = arm_locked(task, cpu, deadline_ns);
    crate::arch::restore_flags(flags);
    ok
}

fn arm_locked(task: &Arc<Task>, cpu: usize, deadline_ns: u64) -> bool {
    disarm_locked(task);
    task.wake_deadline_ns.store(deadline_ns, Ordering::Release);
    match timer_queue::arm(
        cpu,
        deadline_ns,
        0,
        wake_timeout_cb,
        task.id.as_u64() as usize,
    ) {
        Some(handle) => {
            task.wake_timer.store(handle.pack(), Ordering::Release);
            if cpu == crate::arch::percpu::current_cpu_index() {
                crate::process::scheduler::rearm_current_cpu();
            } else {
                crate::process::scheduler::rearm_cpu_remote(cpu);
            }
            true
        }
        None => {
            OVERFLOW_COUNT.fetch_add(1, Ordering::Relaxed);
            false
        }
    }
}

pub fn disarm(task: &Arc<Task>) {
    let flags = crate::arch::save_flags_and_cli();
    disarm_locked(task);
    crate::arch::restore_flags(flags);
}

fn disarm_locked(task: &Arc<Task>) {
    let raw = task.wake_timer.swap(0, Ordering::AcqRel);
    if raw != 0 {
        timer_queue::cancel(Handle::unpack(raw));
    }
    task.wake_deadline_ns.store(0, Ordering::Release);
}

pub fn disarm_current() {
    if let Some(task) = super::current_task_clone() {
        disarm(&task);
    }
}
