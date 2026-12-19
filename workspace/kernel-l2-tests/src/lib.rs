//! L2 host-test harness for the Bedrock kernel.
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
    // The real arch facade re-exports the backend's IRQ helpers at the
    // `crate::arch` root; mirror that so included kernel sources resolve.
    pub use self::x86_64::{restore_flags, save_flags_and_cli};

    /// Alias matching `crate::arch::percpu` used by included sources.
    pub mod percpu {
        pub use super::x86_64::percpu::*;
    }

    /// Mirror of `kernel/src/arch/xshim.rs` on the x86_64 host: the real
    /// `x86_64` crate types, exactly like the kernel build.
    pub mod xshim {
        pub use x86_64::{
            structures::paging::{
                mapper::TranslateResult, PageTableFlags, PhysFrame, Size2MiB, Size4KiB,
                Translate,
            },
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
}

/// Fake process layer: single fake task; blocking is a test failure.
pub mod process {
    use core::{
        fmt,
        sync::atomic::{AtomicU64, Ordering},
    };

    /// Mirror of kernel TaskId (u64 newtype).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct TaskId(pub u64);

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

    /// Fake current task: always TaskId(1).
    pub fn current_task_id() -> Option<TaskId> {
        Some(TaskId(CURRENT.load(Ordering::Relaxed)))
    }

    /// Stand-in panic: kernel code must never reach this in host tests.
    pub fn block_current_task() {
        panic!("process::block_current_task called on host : test tried to block");
    }

    /// No-op on the host (nothing to wake); matches kernel bool signature.
    pub fn wake_task(_id: TaskId) -> bool {
        false
    }

    /// Mirror of kernel/src/process/signal.rs surface used by pure modules.
    pub mod signal {
        /// Host stand-in: the single fake task has no pending signals.
        pub fn has_pending_signals() -> bool {
            false
        }
    }
}

/// Fake silo layer: boot-time debug registration is off on the host.
pub mod silo {
    pub fn debug_boot_reg_active() -> bool {
        false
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

/// Debug configuration toggles, verbatim from the kernel (pure atomics).
#[path = "../../kernel/src/debug_cfg.rs"]
pub mod debug_cfg;

// E9 debug-port macros: the real ones write to I/O port 0xe9, a privileged
// operation on the host. Evaluate the arguments (so formatting/types still
// check) and discard the output.
#[macro_export]
macro_rules! e9_mark {
    ($byte:expr) => {{
        let _ = $byte;
    }};
}

#[macro_export]
macro_rules! e9_println {
    () => {};
    ($($arg:tt)*) => {{
        let _ = format_args!($($arg)*);
    }};
}

// Real kernel sync primitives, included verbatim into a mirror module tree
// so their internal `use super::...` references keep working.
#[path = "mirror/sync.rs"]
pub mod sync;

/// Mirror of kernel/src/syscall : only the pieces pure modules need.
#[path = "mirror/syscall.rs"]
pub mod syscall;

/// Boot-time TOML configuration parser, verbatim from the kernel (generated
/// by `build.rs`, which only relaxes one upstream-broken inline test input).
pub mod boot_toml {
    include!(concat!(env!("OUT_DIR"), "/boot_toml.rs"));
}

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
