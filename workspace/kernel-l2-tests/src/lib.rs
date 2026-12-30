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

//! L2 host-test harness for the Le_Socle kernel.
//!
//! This crate compiles **verbatim copies** of the kernel's pure modules via
//! `#[path]` includes, resolving their `crate::` dependencies against
//! functional stand-ins defined here:
//!
//! - `sync::irq` : fake: single-threaded host, `with_irqs_disabled` is a no-op
//!   wrapper handing out a dummy [`IrqDisabledToken`].
//! - `memory` : fake frame allocator backed by an in-memory arena, exposing
//!   the same `allocate_frame`/`free_frame`/`PhysFrame` surface the IPC ring
//!   code uses.
//!
//! Everything else (spinlocks, fixed queues, guardian tokens, IPC rings,
//! TOML boot config parser, syscall error mapping) is the REAL kernel code.
//! The inline `#[cfg(test)]` suites shipped inside those files run here too.

#![feature(negative_impls)]
#![allow(dead_code, unused_imports, unused_variables)]

extern crate alloc;

// ===========================================================================
// Kernel tree mirror : pure modules only
// ===========================================================================

// Root re-export of the fake IRQ layer so included modules resolving
// `crate::sync::*` / memory fakes find it.
pub use sync::irq::{with_irqs_disabled, IrqDisabledToken};

/// Fake arch layer: only the per-CPU preemption hooks the sync primitives
/// touch; on the host there is a single test thread.
pub mod arch {
    pub use x86_64::{restore_flags, save_flags_and_cli};

    /// No TLB shootdown mailbox exists on the host.
    pub fn service_pending_tlb_local() {}

    pub mod timer {
        pub const NS_PER_TICK: u64 = 1_000_000;
    }

    pub mod xshim {
        pub use x86_64::{
            structures::paging::{PageTableFlags, PhysFrame, Size2MiB, Size4KiB},
            PhysAddr, VirtAddr,
        };
    }

    pub mod x86_64 {
        use std::cell::Cell;

        /// Fake RFLAGS returned by `save_flags_and_cli` (IF set).
        pub const FAKE_IF_FLAGS: u64 = 0x200;

        std::thread_local! {
            static FLAGS_SAVES: Cell<u64> = const { Cell::new(0) };
            static FLAGS_RESTORES: Cell<u64> = const { Cell::new(0) };
            static LAST_RESTORED_FLAGS: Cell<u64> = const { Cell::new(0) };
        }

        /// Fake RFLAGS save/restore: single thread, nothing to mask, but the
        /// calls are counted so guardian tests can assert balanced
        /// enter/exit pairs and the exact restored value.
        pub fn save_flags_and_cli() -> u64 {
            FLAGS_SAVES.with(|c| c.set(c.get() + 1));
            FAKE_IF_FLAGS
        }
        pub fn restore_flags(flags: u64) {
            FLAGS_RESTORES.with(|c| c.set(c.get() + 1));
            LAST_RESTORED_FLAGS.with(|c| c.set(flags));
        }
        /// Number of flag saves on the current thread.
        pub fn flags_save_count() -> u64 {
            FLAGS_SAVES.with(Cell::get)
        }
        /// Number of flag restores on the current thread.
        pub fn flags_restore_count() -> u64 {
            FLAGS_RESTORES.with(Cell::get)
        }
        /// Flags passed to the most recent restore on the current thread.
        pub fn last_restored_flags() -> u64 {
            LAST_RESTORED_FLAGS.with(Cell::get)
        }
        /// Reset the per-thread counters (test isolation).
        pub fn reset_flags_tracking() {
            FLAGS_SAVES.with(|c| c.set(0));
            FLAGS_RESTORES.with(|c| c.set(0));
            LAST_RESTORED_FLAGS.with(|c| c.set(0));
        }

        pub mod percpu {
            pub const MAX_CPUS: usize = 32;

            static COUNT: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

            pub fn preempt_disable() {
                COUNT.fetch_add(1, core::sync::atomic::Ordering::SeqCst);
            }
            pub fn preempt_enable() {
                let prev = COUNT.fetch_sub(1, core::sync::atomic::Ordering::SeqCst);
                debug_assert!(prev > 0, "unbalanced preempt_enable");
            }
            #[allow(dead_code)]
            pub fn preempt_count() -> usize {
                COUNT.load(core::sync::atomic::Ordering::SeqCst)
            }
            #[allow(dead_code)]
            pub fn current_cpu_index() -> usize {
                0
            }
            #[allow(dead_code)]
            pub fn cpu_count() -> usize {
                MAX_CPUS
            }
        }
    }

    pub mod percpu {
        pub use super::x86_64::percpu::*;
    }
}

/// Fake process layer: single fake task; blocking is a test failure.
pub mod process {
    use alloc::sync::Arc;
    use core::{
        fmt,
        sync::atomic::{AtomicU64, Ordering},
    };

    /// Mirror of kernel TaskId (u64 newtype).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct TaskId(pub u64);

    /// Mirror of kernel `Pid` (also used as thread-group id).
    pub type Pid = u32;

    impl TaskId {
        pub fn new() -> Self {
            static NEXT_ID: AtomicU64 = AtomicU64::new(0);
            TaskId(NEXT_ID.fetch_add(1, Ordering::SeqCst))
        }
        pub fn as_u64(self) -> u64 {
            self.0
        }
        pub fn from_u64(raw: u64) -> Self {
            TaskId(raw)
        }
    }

    impl fmt::Display for TaskId {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "{}", self.0)
        }
    }

    static CURRENT: AtomicU64 = AtomicU64::new(1);

    /// Minimal task surface used by timed wait queues.
    pub struct Task {
        pub wake_deadline_ns: AtomicU64,
    }

    impl Task {
        pub fn new() -> Self {
            Self {
                wake_deadline_ns: AtomicU64::new(0),
            }
        }
    }

    /// Fake current task: always TaskId(1).
    pub fn current_task_id() -> Option<TaskId> {
        Some(TaskId(CURRENT.load(Ordering::Relaxed)))
    }

    /// Timed waits cannot block on the host; expired-deadline paths need no task.
    pub fn current_task_clone() -> Option<Arc<Task>> {
        None
    }

    /// No real task registry exists in the host harness.
    pub fn get_task_by_id(_id: TaskId) -> Option<Arc<Task>> {
        None
    }

    /// Stand-in panic: kernel code must never reach this in host tests.
    pub fn block_current_task() {
        panic!("process::block_current_task called on host : test tried to block");
    }

    /// No-op on the host (nothing to wake); matches kernel bool signature.
    pub fn wake_task(_id: TaskId) -> bool {
        false
    }

    pub fn wake_task_here(id: TaskId) -> bool {
        wake_task(id)
    }

    pub mod scheduler {
        pub fn ticks() -> u64 {
            0
        }

        /// Monotonic clock used by the scheduler and wait queues. The host
        /// harness has no timer, so time is frozen (same value the previous
        /// `ticks() * NS_PER_TICK` formula produced).
        pub fn now_ns() -> u64 {
            0
        }
    }

    pub mod timeout {
        use super::*;
        pub fn arm(_task: &Arc<Task>, _deadline_ns: u64) -> bool {
            true
        }
        pub fn disarm(_task: &Arc<Task>) {}
    }

    pub mod signal {
        pub fn has_pending_signals() -> bool {
            false
        }
    }

    /// Kernel worker threads in the Linux socket layer wake waiters after
    /// pipe/socket buffer mutations; host tests have no socket waiters.
    pub mod linux_socket {
        pub fn unix_wake_waiters() {}
    }
}

/// Fake silo layer: boot-time debug registration is off on the host.
pub mod silo {
    pub fn debug_boot_reg_active() -> bool {
        false
    }

    /// Default IPC namespace key for host-side namespace tests.
    pub fn current_ipc_namespace_key() -> u32 {
        0
    }
}

/// Host debug switches used by verbatim kernel modules.
pub mod debug_cfg {
    pub const E9_TRACE_LOCKS: bool = false;

    pub const fn is_quiet() -> bool {
        true
    }
}

// Shims for hardware-bound kernel modules referenced by included sources
// (`crate::ostd`, `crate::hardware`). Variant sets match the real enums.
pub mod ostd {
    pub mod util {
        #[derive(Debug)]
        pub enum Error {
            OutOfMemory,
            InvalidArgument,
            NotFound,
            AlreadyExists,
            PermissionDenied,
            Busy,
            PageFault,
            ArchError(u8),
        }
    }
    pub mod mm {
        #[derive(Debug)]
        pub enum MapError {
            OutOfBounds,
            NotOwner,
            AlreadyMapped,
            InvalidAddress,
            OutOfMemory,
            ArchError(u8),
        }
    }
}

pub mod hardware {
    pub mod storage {
        pub mod virtio_block {
            #[derive(Debug)]
            pub enum BlockError {
                IoError,
                InvalidSector,
                BufferTooSmall,
                NotReady,
            }
        }
    }
}

// Kernel serial macros: route to stderr so test output stays visible.
#[macro_export]
macro_rules! serial_println {
    ($($arg:tt)*) => { eprintln!($($arg)*) };
}

#[macro_export]
macro_rules! serial_print {
    ($($arg:tt)*) => { eprint!($($arg)*) };
}

#[macro_export]
macro_rules! serial_force_println {
    ($($arg:tt)*) => { eprintln!($($arg)*) };
}

// Debug-port output is unavailable from host userspace.
#[macro_export]
macro_rules! e9_mark {
    ($mark:expr) => {{
        let _ = $mark;
    }};
}

#[macro_export]
macro_rules! e9_println {
    ($($arg:tt)*) => {};
}

// Real kernel sync primitives, included verbatim into a mirror module tree
// so their internal `use super::...` references keep working.
#[path = "mirror/sync.rs"]
pub mod sync;
#[path = "../../kernel/src/timer_queue.rs"]
pub mod timer_queue;
#[path = "../../kernel/src/arch/x86_64/time_math.rs"]
pub mod time_math;

/// Mirror of kernel/src/syscall : only the pieces pure modules need.
#[path = "mirror/syscall.rs"]
pub mod syscall;

/// Boot-time TOML configuration parser, verbatim from the kernel.
#[path = "../../kernel/src/boot/toml.rs"]
pub mod boot_toml;

/// Flattened Device Tree (FDT/DTB) parser, verbatim from the kernel (#77).
#[path = "../../kernel/src/boot/dtb.rs"]
pub mod dtb;

#[path = "mirror/ipc.rs"]
pub mod ipc;

/// Namespace (Plan-9 style scheme table), verbatim; depends only on
/// `sync::SpinLock` and `syscall_error`.
#[path = "../../kernel/src/namespace/mod.rs"]
pub mod namespace;

/// FAIR-class nice values, verbatim (pure).
#[path = "../../kernel/src/process/sched_classes/nice.rs"]
pub mod sched_nice;

/// VFS scheme protocol core + router, verbatim (user slices faked at the
/// memory level so no page-table walk happens on the host).
#[path = "mirror/vfs.rs"]
pub mod vfs;

// ===========================================================================
// Functional stand-ins for hardware-bound kernel modules
// ===========================================================================

/// Mirror of kernel/src/boot : entry types are re-exports of strat9_abi.
pub mod boot {
    pub mod entry {
        pub use strat9_abi::boot::{KernelArgs, MemoryKind, MemoryRegion};
    }
}

/// Real kernel memory core (boot_alloc, zone, frame, buddy) with faked HHDM.
#[path = "mirror/memory.rs"]
pub mod memory;

// ===========================================================================
// Framebuffer console : pure helpers mirrored verbatim
// ===========================================================================

/// PSF font parsing (no hardware dependency).
#[path = "../../kernel/src/arch/x86_64/vga/font.rs"]
pub mod vga_font;

/// Wide-store helpers for the linear framebuffer (pure pointer arithmetic).
#[path = "../../kernel/src/arch/x86_64/vga/fastfb.rs"]
pub mod vga_fastfb;

/// Scrollback ring buffer (cells + ring head, no framebuffer).
#[path = "../../kernel/src/arch/x86_64/vga/scrollback.rs"]
pub mod vga_scrollback;

#[cfg(test)]
mod vga_console_tests;
