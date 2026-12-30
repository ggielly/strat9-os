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

//! Strat9-OS Syscall Interface
//!
//! Implements the kernel-side syscall dispatcher and handlers for the
//! Strat9-OS native ABI.
//!
//! Syscall numbers are organized in blocks of 100:
//!
//! - 000-099 : Capabilities (handle management)
//! - 100-199: memory
//! - 200-299: IPC
//! - 300-399: process/thread
//! - 400-499: filesystem/VFS
//! - 500-599: time/alarms
//! - 600-699: debug/profiling

pub mod chan;
pub mod debug;
pub mod dispatcher;
pub mod error;
pub mod exec;
pub mod fcntl;
pub mod fork;
pub mod futex;
pub mod iommu;
pub mod ipc_port;
pub mod ipc_ring;
pub mod ipc_v2;
pub mod linux;
pub mod linux_io_uring;
pub mod linux_socket;
pub mod mmap;
pub mod net;
pub mod numbers;
pub mod pci;
pub mod poll;
pub mod privilege;
pub mod process;
pub mod random;
pub mod robust_list;
pub mod sched;
pub mod semaphore;
pub mod signal;
pub mod time;
pub mod trace;
pub mod transport;
#[cfg(target_arch = "x86_64")]
pub mod vmm;
pub mod volume;
pub mod wait;

/// Returns whether `addr` is a canonical x86_64 virtual address (4-level
/// paging). Other architectures accept every address here.
#[inline]
pub(crate) fn canonical_user_addr(addr: u64) -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        let sign = addr >> 47;
        sign == 0 || sign == 0x1_FFFF
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = addr;
        true
    }
}

pub use dispatcher::dispatch;
pub use exec::sys_execve;
pub use fcntl::sys_fcntl;
pub use fork::sys_fork;
pub use time::{sys_clock_gettime, sys_nanosleep};

/// Stack frame passed to the Rust syscall dispatcher.
///
/// This matches the push order in `syscall_entry` (arch/x86_64/syscall.rs).
/// The struct is laid out in memory from low to high address (RSP grows down,
/// so first push = highest address, last push = lowest = RSP).
#[repr(C)]
pub struct SyscallFrame {
    // Pushed last => at lowest address (RSP points here)
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub rbp: u64,
    pub rbx: u64,
    pub r11: u64, // user RFLAGS
    pub r10: u64, // arg 4
    pub r9: u64,  // arg 6
    pub r8: u64,  // arg 5
    pub rsi: u64, // arg 2
    pub rdi: u64, // arg 1
    pub rdx: u64, // arg 3
    pub rcx: u64, // user RIP
    pub rax: u64, // syscall number / return value

    // IRET frame follows (pushed first => highest address)
    pub iret_rip: u64,
    pub iret_cs: u64,
    pub iret_rflags: u64,
    pub iret_rsp: u64,
    pub iret_ss: u64,
}
