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

//! Runtime self-test for the Linux x86_64 syscall personality.
//!
//! Spawns a Ring-3 task whose process selected `ProcessAbi::Linux` and runs a
//! tiny Linux-numbered program: `getpid(39)`, `socket(41)` + `close(3)`,
//! `brk(12)`, `uname(63)`, `getuid(102)`, `socketpair(53)`, `epoll_create1(291)`,
//! `epoll_ctl(233)`, `epoll_wait(232)`, pipe I/O and `exit_group(231)`. On the native dispatcher these
//! numbers are undefined (`ENOSYS`) or collide with unrelated Strat9 calls, so
//! exit status 0 proves the Linux table was selected and the wire layout
//! written by `uname` is the Linux `struct utsname`.
//!
//! Runs only in the selftest ISO (`feature = "selftest"`).

use alloc::{boxed::Box, sync::Arc};

use crate::{
    memory::address_space::{AddressSpace, VmaFlags, VmaType},
    process::{
        current_task_id, scheduler::add_task_with_parent, task::Task, try_wait_child, ProcessAbi,
        TaskId, TaskPriority, WaitChildResult,
    },
};

const USER_CODE_ADDR: u64 = 0x0040_0000;
const USER_STACK_ADDR: u64 = 0x0080_0000;
const USER_STACK_TOP: u64 = USER_STACK_ADDR + 0x1000;
const WAIT_TIMEOUT_TICKS: u64 = 500;

/// Linux-numbered x86_64 payload (see module docs).
///
/// Assembly source:
/// ```text
///   mov eax, 39 ; getpid
///   syscall
///   test rax, rax ; jle fail
///   mov edi, 2 ; socket(AF_INET, SOCK_STREAM, 0)
///   mov esi, 1
///   xor edx, edx
///   mov eax, 41 ; socket
///   syscall
///   cmp rax, 3 ; jl fail
///   mov edi, eax ; close(fd)
///   mov eax, 3
///   syscall
///   test rax, rax ; jnz fail
///   xor edi, edi
///   mov eax, 12 ; brk(0)
///   syscall
///   test rax, rax ; jz fail
///   sub rsp, 512
///   mov rdi, rsp
///   mov eax, 63 ; uname
///   syscall
///   test rax, rax ; jnz fail
///   mov rbx, 0x00000078756e694c ; "Linux\0\0\0"
///   cmp qword ptr [rsp], rbx ; jne fail
///   mov eax, 102 ; getuid
///   syscall
///   test rax, rax ; jnz fail
///   xor edi, edi
///   mov eax, 231 ; exit_group(0)
///   syscall
/// fail:
///   mov edi, 1
///   mov eax, 231 ; exit_group(1)
///   syscall
///   jmp fail
/// ```
const LINUX_TEST_PROGRAM: &[u8] = &[
    0x48, 0x81, 0xec, 0x80, 0x00, 0x00, 0x00, 0xb8, 0x27, 0x00, 0x00, 0x00, 0x0f, 0x05, 0x48, 0x85,
    0xc0, 0x0f, 0x8e, 0x99, 0x01, 0x00, 0x00, 0xbf, 0x02, 0x00, 0x00, 0x00, 0xbe, 0x01, 0x00, 0x00,
    0x00, 0x31, 0xd2, 0xb8, 0x29, 0x00, 0x00, 0x00, 0x0f, 0x05, 0x48, 0x85, 0xc0, 0x0f, 0x88, 0x84,
    0x01, 0x00, 0x00, 0x89, 0xc7, 0xb8, 0x03, 0x00, 0x00, 0x00, 0x0f, 0x05, 0x48, 0x85, 0xc0, 0x0f,
    0x85, 0x79, 0x01, 0x00, 0x00, 0x31, 0xff, 0xb8, 0x0c, 0x00, 0x00, 0x00, 0x0f, 0x05, 0x48, 0x85,
    0xc0, 0x0f, 0x84, 0x6e, 0x01, 0x00, 0x00, 0x48, 0x81, 0xec, 0x00, 0x02, 0x00, 0x00, 0x48, 0x89,
    0xe7, 0xb8, 0x3f, 0x00, 0x00, 0x00, 0x0f, 0x05, 0x48, 0x85, 0xc0, 0x0f, 0x85, 0x5b, 0x01, 0x00,
    0x00, 0x48, 0xbb, 0x4c, 0x69, 0x6e, 0x75, 0x78, 0x00, 0x00, 0x00, 0x48, 0x39, 0x1c, 0x24, 0x0f,
    0x85, 0x4e, 0x01, 0x00, 0x00, 0x48, 0x81, 0xc4, 0x00, 0x02, 0x00, 0x00, 0xb8, 0x66, 0x00, 0x00,
    0x00, 0x0f, 0x05, 0x48, 0x85, 0xc0, 0x0f, 0x85, 0x3e, 0x01, 0x00, 0x00, 0xbf, 0x01, 0x00, 0x00,
    0x00, 0xbe, 0x01, 0x00, 0x00, 0x00, 0x31, 0xd2, 0x49, 0x89, 0xe2, 0xb8, 0x35, 0x00, 0x00, 0x00,
    0x0f, 0x05, 0x48, 0x85, 0xc0, 0x0f, 0x85, 0x26, 0x01, 0x00, 0x00, 0xc6, 0x44, 0x24, 0x08, 0x41,
    0x8b, 0x3c, 0x24, 0x48, 0x8d, 0x74, 0x24, 0x08, 0xba, 0x01, 0x00, 0x00, 0x00, 0xb8, 0x01, 0x00,
    0x00, 0x00, 0x0f, 0x05, 0x48, 0x83, 0xf8, 0x01, 0x0f, 0x85, 0x0a, 0x01, 0x00, 0x00, 0x31, 0xff,
    0xb8, 0x23, 0x01, 0x00, 0x00, 0x0f, 0x05, 0x48, 0x85, 0xc0, 0x0f, 0x88, 0xff, 0x00, 0x00, 0x00,
    0x49, 0x89, 0xc4, 0xc7, 0x44, 0x24, 0x10, 0x01, 0x00, 0x00, 0x00, 0x48, 0xb8, 0x88, 0x77, 0x66,
    0x55, 0x44, 0x33, 0x22, 0x11, 0x48, 0x89, 0x44, 0x24, 0x14, 0x44, 0x89, 0xe7, 0xbe, 0x01, 0x00,
    0x00, 0x00, 0x8b, 0x54, 0x24, 0x04, 0x4c, 0x8d, 0x54, 0x24, 0x10, 0xb8, 0xe9, 0x00, 0x00, 0x00,
    0x0f, 0x05, 0x48, 0x85, 0xc0, 0x0f, 0x85, 0xcb, 0x00, 0x00, 0x00, 0x44, 0x89, 0xe7, 0x48, 0x8d,
    0x74, 0x24, 0x20, 0xba, 0x01, 0x00, 0x00, 0x00, 0x45, 0x31, 0xd2, 0xb8, 0xe8, 0x00, 0x00, 0x00,
    0x0f, 0x05, 0x48, 0x83, 0xf8, 0x01, 0x0f, 0x85, 0xb1, 0x00, 0x00, 0x00, 0x48, 0xb8, 0x88, 0x77,
    0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x48, 0x39, 0x44, 0x24, 0x24, 0x0f, 0x85, 0xa3, 0x00, 0x00,
    0x00, 0x8b, 0x7c, 0x24, 0x04, 0x48, 0x8d, 0x74, 0x24, 0x30, 0xba, 0x01, 0x00, 0x00, 0x00, 0x31,
    0xc0, 0x0f, 0x05, 0x48, 0x83, 0xf8, 0x01, 0x0f, 0x85, 0x8e, 0x00, 0x00, 0x00, 0x80, 0x7c, 0x24,
    0x30, 0x41, 0x0f, 0x85, 0x8a, 0x00, 0x00, 0x00, 0x44, 0x89, 0xe7, 0xb8, 0x03, 0x00, 0x00, 0x00,
    0x0f, 0x05, 0x8b, 0x3c, 0x24, 0xb8, 0x03, 0x00, 0x00, 0x00, 0x0f, 0x05, 0x8b, 0x7c, 0x24, 0x04,
    0xb8, 0x03, 0x00, 0x00, 0x00, 0x0f, 0x05, 0x31, 0xff, 0xb8, 0xe7, 0x00, 0x00, 0x00, 0x0f, 0x05,
    0xbf, 0x01, 0x00, 0x00, 0x00, 0xeb, 0x60, 0xbf, 0x02, 0x00, 0x00, 0x00, 0xeb, 0x59, 0xbf, 0x03,
    0x00, 0x00, 0x00, 0xeb, 0x52, 0xbf, 0x04, 0x00, 0x00, 0x00, 0xeb, 0x4b, 0xbf, 0x05, 0x00, 0x00,
    0x00, 0xeb, 0x44, 0xbf, 0x06, 0x00, 0x00, 0x00, 0xeb, 0x3d, 0xbf, 0x07, 0x00, 0x00, 0x00, 0xeb,
    0x36, 0xbf, 0x08, 0x00, 0x00, 0x00, 0xeb, 0x2f, 0xbf, 0x09, 0x00, 0x00, 0x00, 0xeb, 0x28, 0xbf,
    0x0a, 0x00, 0x00, 0x00, 0xeb, 0x21, 0xbf, 0x0b, 0x00, 0x00, 0x00, 0xeb, 0x1a, 0xbf, 0x0c, 0x00,
    0x00, 0x00, 0xeb, 0x13, 0xbf, 0x0d, 0x00, 0x00, 0x00, 0xeb, 0x0c, 0xbf, 0x0e, 0x00, 0x00, 0x00,
    0xeb, 0x05, 0xbf, 0x0f, 0x00, 0x00, 0x00, 0xb8, 0xe7, 0x00, 0x00, 0x00, 0x0f, 0x05, 0xeb, 0xfe,
];

#[repr(C)]
struct UserLaunchCtx {
    user_rip: u64,
    user_rsp: u64,
}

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

#[cfg(target_arch = "riscv64")]
extern "C" fn ring3_test_trampoline(_ctx_ptr: u64) -> ! {
    panic!("RISC-V user-mode test trampoline is not implemented")
}

fn spawn_linux_user_task(
    name: &'static str,
    code: &[u8],
    parent: TaskId,
) -> Result<TaskId, &'static str> {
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
    user_as.map_region(
        USER_CODE_ADDR,
        1,
        code_flags,
        VmaType::Code,
        crate::memory::address_space::VmaPageSize::Small,
    )?;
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

    let task = Task::new_user_task(
        ring3_test_trampoline as u64,
        user_as,
        name,
        TaskPriority::Normal,
    )?;
    // This is the property under test: the process uses Linux numbers.
    task.process.set_abi(ProcessAbi::Linux);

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

fn wait_child_exit(parent: TaskId, child: TaskId) -> Result<i32, &'static str> {
    let start = crate::process::scheduler::ticks();
    loop {
        match try_wait_child(parent, Some(child)) {
            WaitChildResult::Reaped { status, .. } => return Ok(status),
            WaitChildResult::NoChildren => return Err("child not found"),
            WaitChildResult::StillRunning => {
                let now = crate::process::scheduler::ticks();
                if now.saturating_sub(start) > WAIT_TIMEOUT_TICKS {
                    let _ = crate::process::kill_task(child);
                    return Err("wait timeout");
                }
                crate::process::block_current_task();
            }
        }
    }
}

extern "C" fn linux_abi_test_main() -> ! {
    let parent = match current_task_id() {
        Some(id) => id,
        None => {
            crate::serial_println!("[linux-abi-test] FAIL: no current task id");
            crate::process::scheduler::exit_current_task(1);
        }
    };

    let result = match spawn_linux_user_task("linux-abi-user", LINUX_TEST_PROGRAM, parent) {
        Ok(child) => match wait_child_exit(parent, child) {
            Ok(0) => true,
            Ok(status) => {
                crate::serial_println!("[linux-abi-test] FAIL: child exit={}", status);
                false
            }
            Err(err) => {
                crate::serial_println!("[linux-abi-test] FAIL: {}", err);
                false
            }
        },
        Err(err) => {
            crate::serial_println!("[linux-abi-test] FAIL: spawn: {}", err);
            false
        }
    };

    crate::serial_println!(
        "[linux-abi-test] summary: {}",
        if result { "PASS" } else { "FAIL" }
    );
    crate::process::scheduler::exit_current_task(0);
}

/// Creates the Linux ABI selftest task.
pub fn create_linux_abi_test_task() {
    if let Ok(task) = Task::new_kernel_task_with_stack(
        linux_abi_test_main,
        "linux-abi-test",
        TaskPriority::Normal,
        32 * 1024,
    ) {
        crate::process::add_task(task);
    } else {
        crate::serial_println!("[linux-abi-test] FAIL: failed to create task");
    }
}
