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

//! Kernel thread API (`kthread`).
//!
//! Ergonomic wrapper over [`Task::new_kernel_task`] + `add_task` for spawning
//! closure-based kernel threads. Kernel threads stay internal: they never go
//! through `/thread/*` because `SYS_THREAD_CREATE` / `/thread/create` refuse
//! kernel parents by design.
//!
//! ```ignore
//! let tid = kthread::spawn("gc-worker", || {
//!     loop { /* ... */ kthread::yield_now(); }
//! })?;
//! ```

use crate::process::{
    scheduler::add_task,
    task::{Task, TaskId, TaskPriority},
};
use alloc::{boxed::Box, sync::Arc};

/// Trampoline for closure-based kernel threads.
///
/// Rebuilds the boxed closure from the raw argument, runs it, then exits the
/// calling task so the scheduler reclaims the kernel stack.
extern "C" fn kthread_trampoline(arg0: u64) -> ! {
    // SAFETY: `arg0` was produced by `Box::into_raw` in `spawn` for this task
    // only; nobody else holds or frees that pointer.
    let closure = unsafe { Box::from_raw(arg0 as *mut Box<dyn FnOnce() + Send>) };
    // Consumes the boxed closure (outer Box included).
    closure();
    crate::process::scheduler::exit_current_task(0)
}

/// Spawn a kernel thread running `f`.
///
/// The task owns its name and releases it when the last task reference is dropped.
///
/// Returns the `TaskId` of the new task once it is registered with the
/// scheduler (it may not have started running yet).
pub fn spawn<F: FnOnce() + Send + 'static>(name: &str, f: F) -> Result<TaskId, &'static str> {
    spawn_inner(name, None, None, f)
}

/// Spawn a kernel worker thread that borrows `process` (address space and fd
/// table) from an owner task, optionally with a fixed CPU affinity mask.
///
/// Used by `IORING_SETUP_SQPOLL` so the polling thread runs in the ring
/// owner's VFS/fd/user-memory context without sharing its signal/exit
/// lifecycle. Its exit path skips process teardown.
pub fn spawn_with_process<F: FnOnce() + Send + 'static>(
    name: &str,
    process: Arc<crate::process::process::Process>,
    priority: TaskPriority,
    affinity_cpu: Option<usize>,
    f: F,
) -> Result<TaskId, &'static str> {
    spawn_inner(name, Some(process), Some((priority, affinity_cpu)), f)
}

fn spawn_inner<F: FnOnce() + Send + 'static>(
    name: &str,
    process: Option<Arc<crate::process::process::Process>>,
    options: Option<(TaskPriority, Option<usize>)>,
    f: F,
) -> Result<TaskId, &'static str> {
    let stored: Box<dyn FnOnce() + Send> = Box::new(f);

    // `Task::new_kernel_task_with_stack` declares `extern "C" fn() -> !`, while
    // the scheduler bootstrap (`task_entry_trampoline` -> `task_post_switch_enter`)
    // always invokes the entry with one register argument (RDI = r13 slot).
    // Transmute here so our trampoline can receive the closure pointer : this
    // mirrors the transmute performed by `task_post_switch_enter` itself.
    let entry: extern "C" fn() -> ! =
        unsafe { core::mem::transmute(kthread_trampoline as *const ()) };

    let (priority, affinity_cpu) = options.unwrap_or((TaskPriority::Normal, None));
    let mut task = Task::new_kernel_task_with_stack(
        entry,
        name,
        priority,
        Task::DEFAULT_STACK_SIZE,
    )?;

    if let Some(process) = process {
        let task_mut = Arc::get_mut(&mut task).ok_or("kthread task already shared")?;
        task_mut.process = process;
        task_mut.is_kthread.store(true, core::sync::atomic::Ordering::Relaxed);
    }
    if let Some(cpu) = affinity_cpu {
        let task_mut = Arc::get_mut(&mut task).ok_or("kthread task already shared")?;
        let bit = 1u64.checked_shl(cpu as u32).unwrap_or(0);
        task_mut.affinity_mask.store(bit, core::sync::atomic::Ordering::Relaxed);
        task_mut.home_cpu.store(cpu, core::sync::atomic::Ordering::Relaxed);
    }

    // Only leak the closure into the task frame once task creation succeeded,
    // so a failed allocation cannot leak the box.
    let arg0 = Box::into_raw(Box::new(stored)) as u64;

    // CpuContext initial stack layout: r15, r14, r13(arg), r12(entry), rbp, rbx, ret.
    // Seed r13 with the closure pointer: task_entry_trampoline forwards it to
    // `kthread_trampoline` as its single argument, mirroring the user-thread
    // bootstrap seeding in `thread_ops`.
    unsafe {
        let ctx = &mut *task.context.get();
        let frame = ctx.saved_rsp as *mut u64;
        *frame.add(2) = arg0;
    }

    let id = task.id;
    add_task(task);
    Ok(id)
}

/// Cooperative yield for kernel threads.
pub fn yield_now() {
    crate::process::yield_task();
}

/// `TaskId` of the calling kernel thread, if one is current.
pub fn current_tid() -> Option<TaskId> {
    crate::process::current_task_id()
}

/// Convenience: clone of the current task's `Arc<Task>`, if any.
pub fn current_task() -> Option<Arc<Task>> {
    crate::process::current_task_clone()
}
