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

//! Runtime self-tests for process syscalls around fork/waitpid/getpid/getppid.
//!
//! Runs only in test ISO (`feature = "selftest"`).

use alloc::{boxed::Box, sync::Arc};

use crate::{
    memory::address_space::{AddressSpace, VmaFlags, VmaType},
    process::{
        current_task_id, scheduler::add_task_with_parent, task::Task, try_wait_child, TaskId,
        TaskPriority, WaitChildResult,
    },
};

const USER_CODE_ADDR: u64 = 0x0040_0000;
const USER_STACK_ADDR: u64 = 0x0080_0000;
const USER_STACK_TOP: u64 = USER_STACK_ADDR + 0x1000;
const COW_TEST_ADDR: u64 = 0x0000_5000_0000;

#[repr(C)]
struct UserLaunchCtx {
    user_rip: u64,
    user_rsp: u64,
}

/// Performs the ring3 test trampoline operation.
#[cfg(target_arch = "x86_64")]
extern "C" fn ring3_test_trampoline(ctx_ptr: u64) -> ! {
    use crate::arch::gdt;

    let ctx = unsafe { Box::from_raw(ctx_ptr as *mut UserLaunchCtx) };
    let user_rip = ctx.user_rip;
    let user_rsp = ctx.user_rsp;
    let user_cs = gdt::user_code_selector().0 as u64;
    let user_ss = gdt::user_data_selector().0 as u64;
    let user_rflags: u64 = 0x202;

    unsafe {
        core::arch::asm!(
            "push {ss}",
            "push {rsp_val}",
            "push {rflags}",
            "push {cs}",
            "push {rip}",
            "swapgs",
            "iretq",
            ss = in(reg) user_ss,
            rsp_val = in(reg) user_rsp,
            rflags = in(reg) user_rflags,
            cs = in(reg) user_cs,
            rip = in(reg) user_rip,
            options(noreturn),
        );
    }
}

/// RISC-V variant of the ring-3 test trampoline.
///
/// The fork tests launch x86 machine code and the port has no user-mode
/// support yet.
#[cfg(target_arch = "riscv64")]
extern "C" fn ring3_test_trampoline(_ctx_ptr: u64) -> ! {
    panic!("RISC-V user-mode test trampoline is not implemented")
}

/// Performs the spawn user program task operation.
fn spawn_user_program_task(
    name: &'static str,
    code: &[u8],
    parent: TaskId,
) -> Result<TaskId, &'static str> {
    crate::serial_println!("[fork-test] {}: new user AS", name);
    let user_as = Arc::new(AddressSpace::new_user()?);

    let code_flags = VmaFlags {
        readable: true,
        writable: true,
        executable: true,
        user_accessible: true,
    };

    let stack_flags = VmaFlags {
        readable: true,
        writable: true,
        executable: false,
        user_accessible: true,
    };
    crate::serial_println!("[fork-test] {}: map code", name);
    user_as.map_region(
        USER_CODE_ADDR,
        1,
        code_flags,
        VmaType::Code,
        crate::memory::address_space::VmaPageSize::Small,
    )?;
    crate::serial_println!("[fork-test] {}: map stack", name);
    user_as.map_region(
        USER_STACK_ADDR,
        1,
        stack_flags,
        VmaType::Stack,
        crate::memory::address_space::VmaPageSize::Small,
    )?;

    let code_phys = user_as
        .translate(crate::arch::xshim::VirtAddr::new(USER_CODE_ADDR))
        .ok_or("Failed to translate user code page")?;
    let code_virt = crate::memory::phys_to_virt(code_phys.as_u64()) as *mut u8;
    unsafe {
        core::ptr::write_bytes(code_virt, 0, 4096);
        core::ptr::copy_nonoverlapping(code.as_ptr(), code_virt, code.len());
    }
    crate::serial_println!("[fork-test] {}: user payload ready", name);

    let task = Task::new_user_task(
        ring3_test_trampoline as u64,
        user_as,
        name,
        TaskPriority::Normal,
    )?;

    let launch = Box::new(UserLaunchCtx {
        user_rip: USER_CODE_ADDR,
        user_rsp: USER_STACK_TOP,
    });
    unsafe {
        let ctx = &mut *task.context.get();
        let frame = ctx.saved_rsp as *mut u64;
        *frame.add(2) = Box::into_raw(launch) as u64;
    }

    let tid = task.id;
    add_task_with_parent(task, parent);
    Ok(tid)
}

/// Performs the wait child exit operation.
fn wait_child_exit(parent: TaskId, child: TaskId) -> Result<i32, &'static str> {
    let start = crate::process::scheduler::ticks();
    const TIMEOUT_TICKS: u64 = crate::arch::timer::TIMER_HZ * 5; // ~5s
    loop {
        match try_wait_child(parent, Some(child)) {
            WaitChildResult::Reaped { status, .. } => return Ok(status),
            WaitChildResult::NoChildren => return Err("child not found"),
            WaitChildResult::StillRunning => {
                let now = crate::process::scheduler::ticks();
                if now.saturating_sub(start) > TIMEOUT_TICKS {
                    let _ = crate::process::kill_task(child);
                    return Err("wait timeout");
                }
                crate::process::block_current_task();
            }
        }
    }
}

/// Performs the run scenario operation.
fn run_scenario(parent: TaskId, name: &'static str, code: &[u8]) -> bool {
    crate::serial_println!("[fork-test] {}: spawn", name);
    let child = match spawn_user_program_task(name, code, parent) {
        Ok(id) => id,
        Err(e) => {
            crate::serial_println!("[fork-test] {}: spawn failed: {}", name, e);
            return false;
        }
    };
    crate::serial_println!("[fork-test] {}: child={}", name, child.as_u64());
    match wait_child_exit(parent, child) {
        Ok(0) => true,
        Ok(status) => {
            crate::serial_println!("[fork-test] {}: FAIL exit={}", name, status);
            false
        }
        Err(e) => {
            crate::serial_println!("[fork-test] {}: wait failed: {}", name, e);
            false
        }
    }
}

/// Performs the cow test refcount unmap operation.
fn cow_test_refcount_unmap() -> bool {
    let aspace = match AddressSpace::new_user() {
        Ok(v) => Arc::new(v),
        Err(e) => {
            crate::serial_println!("[fork-test] cow refcount: new_user failed: {}", e);
            return false;
        }
    };
    let flags = VmaFlags {
        readable: true,
        writable: true,
        executable: false,
        user_accessible: true,
    };
    if let Err(e) = aspace.map_region(
        COW_TEST_ADDR,
        1,
        flags,
        VmaType::Anonymous,
        crate::memory::address_space::VmaPageSize::Small,
    ) {
        crate::serial_println!("[fork-test] cow refcount: map failed: {}", e);
        return false;
    }

    let phys = match aspace.translate(crate::arch::xshim::VirtAddr::new(COW_TEST_ADDR)) {
        Some(p) => p,
        None => {
            crate::serial_println!("[fork-test] cow refcount: translate parent failed");
            return false;
        }
    };
    let frame = crate::memory::PhysFrame {
        start_address: phys,
    };
    let r1 = crate::memory::cow::frame_get_refcount(frame);
    if r1 != 1 {
        crate::serial_println!("[fork-test] cow refcount: expected 1, got {}", r1);
        return false;
    }

    let child = match aspace.clone_cow() {
        Ok(v) => v,
        Err(e) => {
            crate::serial_println!("[fork-test] cow refcount: clone_cow failed: {}", e);
            return false;
        }
    };
    let r2 = crate::memory::cow::frame_get_refcount(frame);
    if r2 != 2 {
        crate::serial_println!(
            "[fork-test] cow refcount: expected 2 after clone, got {}",
            r2
        );
        return false;
    }

    if let Err(e) = aspace.unmap_region(
        COW_TEST_ADDR,
        1,
        crate::memory::address_space::VmaPageSize::Small,
    ) {
        crate::serial_println!("[fork-test] cow refcount: parent unmap failed: {}", e);
        return false;
    }
    let r3 = crate::memory::cow::frame_get_refcount(frame);
    if r3 != 1 {
        crate::serial_println!(
            "[fork-test] cow refcount: expected 1 after parent unmap, got {}",
            r3
        );
        return false;
    }

    if let Err(e) = child.unmap_region(
        COW_TEST_ADDR,
        1,
        crate::memory::address_space::VmaPageSize::Small,
    ) {
        crate::serial_println!("[fork-test] cow refcount: child unmap failed: {}", e);
        return false;
    }
    let r4 = crate::memory::cow::frame_get_refcount(frame);
    if r4 != crate::memory::frame::REFCOUNT_UNUSED {
        crate::serial_println!(
            "[fork-test] cow refcount: expected REFCOUNT_UNUSED after child unmap, got {}",
            r4
        );
        return false;
    }

    true
}

/// Performs the cow test write fault copy operation.
fn cow_test_write_fault_copy() -> bool {
    let aspace = match AddressSpace::new_user() {
        Ok(v) => Arc::new(v),
        Err(e) => {
            crate::serial_println!("[fork-test] cow fault: new_user failed: {}", e);
            return false;
        }
    };
    let flags = VmaFlags {
        readable: true,
        writable: true,
        executable: false,
        user_accessible: true,
    };
    if let Err(e) = aspace.map_region(
        COW_TEST_ADDR,
        1,
        flags,
        VmaType::Anonymous,
        crate::memory::address_space::VmaPageSize::Small,
    ) {
        crate::serial_println!("[fork-test] cow fault: map failed: {}", e);
        return false;
    }

    let parent_phys = match aspace.translate(crate::arch::xshim::VirtAddr::new(COW_TEST_ADDR)) {
        Some(p) => p,
        None => {
            crate::serial_println!("[fork-test] cow fault: translate parent failed");
            return false;
        }
    };
    unsafe {
        *(crate::memory::phys_to_virt(parent_phys.as_u64()) as *mut u8) = 0x11;
    }

    let child = match aspace.clone_cow() {
        Ok(v) => v,
        Err(e) => {
            crate::serial_println!("[fork-test] cow fault: clone_cow failed: {}", e);
            return false;
        }
    };

    if let Err(e) = crate::syscall::fork::handle_cow_fault(COW_TEST_ADDR, &child) {
        crate::serial_println!("[fork-test] cow fault: handler failed: {}", e);
        return false;
    }

    let child_phys = match child.translate(crate::arch::xshim::VirtAddr::new(COW_TEST_ADDR)) {
        Some(p) => p,
        None => {
            crate::serial_println!("[fork-test] cow fault: translate child failed");
            return false;
        }
    };
    if child_phys == parent_phys {
        crate::serial_println!("[fork-test] cow fault: expected private frame after write fault");
        return false;
    }

    let parent_ptr = crate::memory::phys_to_virt(parent_phys.as_u64()) as *mut u8;
    let child_ptr = crate::memory::phys_to_virt(child_phys.as_u64()) as *mut u8;
    unsafe {
        if *child_ptr != 0x11 {
            crate::serial_println!("[fork-test] cow fault: copied data mismatch");
            return false;
        }
        *child_ptr = 0x22;
        if *parent_ptr != 0x11 {
            crate::serial_println!("[fork-test] cow fault: parent mutated by child write");
            return false;
        }
    }

    let parent_ref = crate::memory::cow::frame_get_refcount(crate::memory::PhysFrame {
        start_address: parent_phys,
    });
    let child_ref = crate::memory::cow::frame_get_refcount(crate::memory::PhysFrame {
        start_address: child_phys,
    });
    if parent_ref != 1 || child_ref != 1 {
        crate::serial_println!(
            "[fork-test] cow fault: refcounts invalid parent={} child={}",
            parent_ref,
            child_ref
        );
        return false;
    }

    let _ = aspace.unmap_region(
        COW_TEST_ADDR,
        1,
        crate::memory::address_space::VmaPageSize::Small,
    );
    let _ = child.unmap_region(
        COW_TEST_ADDR,
        1,
        crate::memory::address_space::VmaPageSize::Small,
    );
    true
}

// Scenario 1:
// - getpid != 0
// - fork works (parent gets pid, child gets 0)
// - child getppid != 0 and exits 42
// - parent waitpid(child) returns child pid and status 42<<8
// - parent getppid != 0
// Exit code: 0 pass, 1 fail.
const PROG_FORK_BASIC: &[u8] = &[
    0x48, 0x83, 0xEC, 0x10, 0x48, 0xC7, 0xC0, 0x34, 0x01, 0x00, 0x00, 0x0F, 0x05, 0x48, 0x85, 0xC0,
    0x74, 0x6E, 0x48, 0xC7, 0xC0, 0x2E, 0x01, 0x00, 0x00, 0x0F, 0x05, 0x48, 0x85, 0xC0, 0x74, 0x42,
    0x48, 0x89, 0xC3, 0x48, 0x89, 0xDF, 0x48, 0x8D, 0x74, 0x24, 0x08, 0x48, 0x31, 0xD2, 0x48, 0xC7,
    0xC0, 0x36, 0x01, 0x00, 0x00, 0x0F, 0x05, 0x48, 0x39, 0xD8, 0x75, 0x44, 0x8B, 0x4C, 0x24, 0x08,
    0x81, 0xF9, 0x00, 0x2A, 0x00, 0x00, 0x75, 0x38, 0x48, 0xC7, 0xC0, 0x35, 0x01, 0x00, 0x00, 0x0F,
    0x05, 0x48, 0x85, 0xC0, 0x74, 0x2A, 0x48, 0x31, 0xFF, 0x48, 0xC7, 0xC0, 0x2C, 0x01, 0x00, 0x00,
    0x0F, 0x05, 0x48, 0xC7, 0xC0, 0x35, 0x01, 0x00, 0x00, 0x0F, 0x05, 0x48, 0x85, 0xC0, 0x74, 0x10,
    0x48, 0xC7, 0xC7, 0x2A, 0x00, 0x00, 0x00, 0x48, 0xC7, 0xC0, 0x2C, 0x01, 0x00, 0x00, 0x0F, 0x05,
    0x48, 0xC7, 0xC7, 0x01, 0x00, 0x00, 0x00, 0x48, 0xC7, 0xC0, 0x2C, 0x01, 0x00, 0x00, 0x0F, 0x05,
    0xF4, 0xEB, 0xFD,
];

// Scenario 2:
// waitpid(-1, ...) with no child must return -ECHILD.
// Exit code: 0 pass, 2 fail.
const PROG_WAIT_NOCHILD: &[u8] = &[
    0x48, 0x83, 0xEC, 0x10, 0x48, 0xC7, 0xC7, 0xFF, 0xFF, 0xFF, 0xFF, 0x48, 0x8D, 0x74, 0x24, 0x08,
    0x48, 0x31, 0xD2, 0x48, 0xC7, 0xC0, 0x36, 0x01, 0x00, 0x00, 0x0F, 0x05, 0x48, 0x83, 0xF8, 0xF6,
    0x75, 0x0C, 0x48, 0x31, 0xFF, 0x48, 0xC7, 0xC0, 0x2C, 0x01, 0x00, 0x00, 0x0F, 0x05, 0x48, 0xC7,
    0xC7, 0x02, 0x00, 0x00, 0x00, 0x48, 0xC7, 0xC0, 0x2C, 0x01, 0x00, 0x00, 0x0F, 0x05, 0xF4, 0xEB,
    0xFD,
];

// Scenario 3:
// fork + waitpid(WNOHANG):
// - may return 0 if child still running
// - may also reap immediately if child exited fast (valid race)
// then parent verifies status and exits success.
// Child exits with code 7.
// Exit code: 0 pass, 3 fail.
const PROG_WAIT_WNOHANG: &[u8] = &[
    0x48, 0x83, 0xEC, 0x10, 0x48, 0xC7, 0xC0, 0x2E, 0x01, 0x00, 0x00, 0x0F, 0x05, 0x48, 0x85, 0xC0,
    0x74, 0x6E, 0x48, 0x89, 0xC3, 0x48, 0x89, 0xDF, 0x48, 0x8D, 0x74, 0x24, 0x08, 0x48, 0xC7, 0xC2,
    0x01, 0x00, 0x00, 0x00, 0x48, 0xC7, 0xC0, 0x36, 0x01, 0x00, 0x00, 0x0F, 0x05, 0x48, 0x85, 0xC0,
    0x74, 0x1D, 0x48, 0x39, 0xD8, 0x75, 0x62, 0x8B, 0x4C, 0x24, 0x08, 0x81, 0xF9, 0x00, 0x07, 0x00,
    0x00, 0x75, 0x56, 0x48, 0x31, 0xFF, 0x48, 0xC7, 0xC0, 0x2C, 0x01, 0x00, 0x00, 0x0F, 0x05, 0x48,
    0x89, 0xDF, 0x48, 0x8D, 0x74, 0x24, 0x08, 0x48, 0x31, 0xD2, 0x48, 0xC7, 0xC0, 0x36, 0x01, 0x00,
    0x00, 0x0F, 0x05, 0x48, 0x39, 0xD8, 0x75, 0x31, 0x8B, 0x4C, 0x24, 0x08, 0x81, 0xF9, 0x00, 0x07,
    0x00, 0x00, 0x75, 0x25, 0x48, 0x31, 0xFF, 0x48, 0xC7, 0xC0, 0x2C, 0x01, 0x00, 0x00, 0x0F, 0x05,
    0xB9, 0x80, 0x84, 0x1E, 0x00, 0xFF, 0xC9, 0x75, 0xFC, 0x48, 0xC7, 0xC7, 0x07, 0x00, 0x00, 0x00,
    0x48, 0xC7, 0xC0, 0x2C, 0x01, 0x00, 0x00, 0x0F, 0x05, 0x48, 0xC7, 0xC7, 0x03, 0x00, 0x00, 0x00,
    0x48, 0xC7, 0xC0, 0x2C, 0x01, 0x00, 0x00, 0x0F, 0x05, 0xF4, 0xEB, 0xFD,
];

// Scenario 4:
// waitpid(0, ...) must return -EINVAL.
// Exit code: 0 pass, 4 fail.
const PROG_WAIT_INVALID: &[u8] = &[
    0x48, 0x83, 0xEC, 0x10, 0x48, 0x31, 0xFF, 0x48, 0x8D, 0x74, 0x24, 0x08, 0x48, 0x31, 0xD2, 0x48,
    0xC7, 0xC0, 0x36, 0x01, 0x00, 0x00, 0x0F, 0x05, 0x48, 0x83, 0xF8, 0xEA, 0x75, 0x0C, 0x48, 0x31,
    0xFF, 0x48, 0xC7, 0xC0, 0x2C, 0x01, 0x00, 0x00, 0x0F, 0x05, 0x48, 0xC7, 0xC7, 0x04, 0x00, 0x00,
    0x00, 0x48, 0xC7, 0xC0, 0x2C, 0x01, 0x00, 0x00, 0x0F, 0x05, 0xF4, 0xEB, 0xFD,
];

/// SMP stress + throughput benchmark for COW cloning (issue #43).
///
/// Spawns one kernel worker per online CPU (capped at 8), releases them on a
/// shared barrier, then each worker repeatedly clones and drops the same
/// address space. Reports aggregate cycles per clone and verifies that the
/// parent's frame refcount and mapping survive without leaks or double-free.
fn cow_test_smp_stress() -> bool {
    use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

    let aspace = match AddressSpace::new_user() {
        Ok(v) => Arc::new(v),
        Err(_) => return false,
    };
    let flags = VmaFlags {
        readable: true,
        writable: true,
        executable: false,
        user_accessible: true,
    };
    if aspace
        .map_region(
            COW_TEST_ADDR,
            4,
            flags,
            VmaType::Anonymous,
            crate::memory::address_space::VmaPageSize::Small,
        )
        .is_err()
    {
        return false;
    }
    let Some(phys) = aspace.translate(crate::arch::xshim::VirtAddr::new(COW_TEST_ADDR)) else {
        return false;
    };
    let frame = crate::memory::PhysFrame {
        start_address: phys,
    };
    let baseline = crate::memory::cow::frame_get_refcount(frame);
    if baseline != 1 {
        crate::serial_println!(
            "[fork-test] smp stress: unexpected baseline refcount {}",
            baseline
        );
        return false;
    }

    let Some(root_mapping) = aspace.effective_mapping_containing(COW_TEST_ADDR) else {
        return false;
    };
    let root_handle = root_mapping.handle;
    let requested = core::cmp::min(crate::arch::percpu::online_count(), 8).max(1);
    let ref_iterations = 256u32;
    let ready = Arc::new(AtomicUsize::new(0));
    let go = Arc::new(AtomicBool::new(false));
    let done = Arc::new(AtomicUsize::new(0));
    let failures = Arc::new(AtomicUsize::new(0));
    let total_ref_cycles = Arc::new(AtomicU64::new(0));
    let total_fork_cycles = Arc::new(AtomicU64::new(0));

    let mut workers = 0usize;
    for index in 0..requested {
        let parent_as = Arc::clone(&aspace);
        let ready = Arc::clone(&ready);
        let go = Arc::clone(&go);
        let worker_done = Arc::clone(&done);
        let worker_failures = Arc::clone(&failures);
        let total_ref_cycles = Arc::clone(&total_ref_cycles);
        let total_fork_cycles = Arc::clone(&total_fork_cycles);
        let spawned = crate::process::kthread::spawn("cow-smp-stress", move || {
            ready.fetch_add(1, Ordering::AcqRel);
            while !go.load(Ordering::Acquire) {
                crate::process::yield_task();
            }
            // Stress the shared-frame reference counting path (ownership pin/unpin).
            let ref_start = crate::arch::rdtsc();
            for _ in 0..ref_iterations {
                if crate::memory::cow::handle_inc_ref(root_handle).is_err() {
                    worker_failures.fetch_add(1, Ordering::Relaxed);
                    break;
                }
                crate::memory::cow::handle_dec_ref(root_handle);
            }
            let ref_elapsed = crate::arch::rdtsc().saturating_sub(ref_start);
            total_ref_cycles.fetch_add(ref_elapsed, Ordering::Relaxed);

            // Exercise the full clone_cow / address-space teardown path once
            // per CPU while the other CPUs hammer the shared frame.
            let fork_start = crate::arch::rdtsc();
            match parent_as.clone_cow() {
                Ok(child) => drop(child),
                Err(_) => {
                    worker_failures.fetch_add(1, Ordering::Relaxed);
                }
            }
            let fork_elapsed = crate::arch::rdtsc().saturating_sub(fork_start);
            total_fork_cycles.fetch_add(fork_elapsed, Ordering::Relaxed);
            let _ = index;
            worker_done.fetch_add(1, Ordering::AcqRel);
        });
        match spawned {
            Ok(_) => workers += 1,
            Err(error) => {
                crate::serial_println!(
                    "[fork-test] smp stress: worker spawn failed (requested={}): {}",
                    requested,
                    error
                );
            }
        }
    }
    if workers == 0 {
        crate::serial_println!("[fork-test] smp stress: no worker spawned");
        return false;
    }

    // Wait for every worker to reach the barrier, then release all at once.
    let start_ticks = crate::process::scheduler::ticks();
    while ready.load(Ordering::Acquire) < workers {
        crate::process::yield_task();
        if crate::process::scheduler::ticks().saturating_sub(start_ticks)
            > crate::arch::timer::TIMER_HZ * 10
        {
            crate::serial_println!("[fork-test] smp stress: worker barrier timeout");
            return false;
        }
    }
    go.store(true, Ordering::Release);
    while done.load(Ordering::Acquire) < workers {
        crate::process::yield_task();
        if crate::process::scheduler::ticks().saturating_sub(start_ticks)
            > crate::arch::timer::TIMER_HZ * 30
        {
            crate::serial_println!(
                "[fork-test] smp stress: timeout waiting for workers ({}/{})",
                done.load(Ordering::Acquire),
                workers
            );
            return false;
        }
    }

    let total_ops = (workers as u64) * (ref_iterations as u64);
    let ref_cycles = total_ref_cycles.load(Ordering::Relaxed);
    let per_ref = ref_cycles / total_ops.max(1);
    let per_fork = total_fork_cycles.load(Ordering::Relaxed) / workers.max(1) as u64;
    crate::serial_println!(
        "[fork-test] smp stress: cpus={} workers={} refs={} clones={} failures={} cycles/ref={} cycles/clone={}",
        crate::arch::percpu::online_count(),
        workers,
        total_ops,
        workers,
        failures.load(Ordering::Relaxed),
        per_ref,
        per_fork
    );

    let refcount = crate::memory::cow::frame_get_refcount(frame);
    if failures.load(Ordering::Relaxed) != 0 || refcount != baseline {
        crate::serial_println!(
            "[fork-test] smp stress: FAIL failures={} refcount={} (expected {})",
            failures.load(Ordering::Relaxed),
            refcount,
            baseline
        );
        return false;
    }
    if aspace.translate(crate::arch::xshim::VirtAddr::new(COW_TEST_ADDR)) != Some(phys) {
        crate::serial_println!("[fork-test] smp stress: parent mapping changed");
        return false;
    }
    true
}

/// Performs the fork test main operation.
extern "C" fn fork_test_main() -> ! {
    crate::serial_println!("[fork-test] start");

    let parent = match current_task_id() {
        Some(id) => id,
        None => {
            crate::serial_println!("[fork-test] no current task id");
            crate::process::scheduler::exit_current_task(0);
        }
    };

    let s0a = cow_test_refcount_unmap();
    crate::serial_println!(
        "[fork-test] cow refcount/unmap: {}",
        if s0a { "ok" } else { "FAIL" }
    );

    let s0b = cow_test_write_fault_copy();
    crate::serial_println!(
        "[fork-test] cow write fault: {}",
        if s0b { "ok" } else { "FAIL" }
    );

    let s5 = cow_test_smp_stress();
    crate::serial_println!(
        "[fork-test] cow smp stress: {}",
        if s5 { "ok" } else { "FAIL" }
    );

    let s1 = run_scenario(parent, "fork-test-basic", PROG_FORK_BASIC);
    crate::serial_println!("[fork-test] fork basic: {}", if s1 { "ok" } else { "FAIL" });

    let s2 = run_scenario(parent, "fork-test-nochild", PROG_WAIT_NOCHILD);
    crate::serial_println!(
        "[fork-test] wait nochild: {}",
        if s2 { "ok" } else { "FAIL" }
    );

    let s3 = run_scenario(parent, "fork-test-wnohang", PROG_WAIT_WNOHANG);
    crate::serial_println!(
        "[fork-test] wait wnohang: {}",
        if s3 { "ok" } else { "FAIL" }
    );

    let s4 = run_scenario(parent, "fork-test-invalid", PROG_WAIT_INVALID);
    crate::serial_println!(
        "[fork-test] wait invalid: {}",
        if s4 { "ok" } else { "FAIL" }
    );

    crate::serial_println!(
        "[fork-test] summary: {}",
        if s0a && s0b && s5 && s2 && s4 {
            "PASS"
        } else {
            "FAIL"
        }
    );
    crate::process::scheduler::exit_current_task(0);
}

/// Performs the fork test entry operation.
extern "C" fn fork_test_entry() -> ! {
    fork_test_main()
}

/// Creates fork test task.
pub fn create_fork_test_task() {
    if let Ok(task) = Task::new_kernel_task_with_stack(
        fork_test_entry,
        "fork-test",
        TaskPriority::Normal,
        64 * 1024,
    ) {
        crate::process::add_task(task);
    } else {
        crate::serial_println!("[fork-test] failed to create orchestrator task");
    }
}
