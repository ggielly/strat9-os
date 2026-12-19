// Architecture-specific userspace ABI definitions and raw syscall entry.
//
// Each backend provides the same public surface: `PAGE_SIZE`,
// `KERNEL_METADATA_SIZE`, the register-context types and `syscall0`..`syscall6`.

#[cfg(target_arch = "x86_64")]
pub mod x86_64;

#[cfg(target_arch = "x86_64")]
pub use x86_64::*;

// The riscv64 backend is also compiled on the host (under `cfg(test)`) so its
// pure layout/ABI helpers can be unit-tested; only its `ecall` wrappers are
// gated on `target_arch = "riscv64"`.
#[cfg(any(target_arch = "riscv64", test))]
pub mod riscv64;

#[cfg(target_arch = "riscv64")]
pub use riscv64::*;
