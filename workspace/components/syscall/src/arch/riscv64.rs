//! RISC-V (riscv64, lp64d) userspace ABI definitions and raw syscall entry.
//!
//! ## Syscall convention (RISC-V psABI)
//!
//! - syscall number in `a7`
//! - arguments in `a0` .. `a6` (we only expose up to 6, matching x86_64)
//! - return value (or negative errno) in `a0`
//! - `ecall` raises an environment-call exception (scause = 8 from U-mode),
//!   trapped and dispatched by the kernel.
//!
//! Registers `t0`-`t6`, `a0`-`a7` and `ra` are caller-saved by the ABI, so a
//! syscall is free to clobber them; `s0`-`s11`, `sp`, `gp` and `tp` are
//! preserved by the kernel.
#[cfg(all(feature = "userspace", target_arch = "riscv64"))]
use crate::error;
use core::{
    mem,
    ops::{Deref, DerefMut},
    slice,
};

pub const PAGE_SIZE: usize = 4096;
/// Size of the metadata region used to transfer information from the kernel to the bootstrapper.
pub const KERNEL_METADATA_SIZE: usize = 4 * PAGE_SIZE;

// ===========================================================================
// Raw syscall invocation (userspace only)
// ===========================================================================

#[cfg(all(feature = "userspace", target_arch = "riscv64"))]
/// Invoke a syscall with no argument registers.
pub unsafe fn syscall0(nr: usize) -> error::Result<usize> {
    let mut ret: usize = 0;
    core::arch::asm!(
        "ecall",
        inout("a0") ret,
        in("a7") nr,
        clobber_abi("C"),
        options(nostack),
    );
    error::Error::demux(ret)
}

#[cfg(all(feature = "userspace", target_arch = "riscv64"))]
/// Invoke a syscall with one argument (`a0`).
pub unsafe fn syscall1(nr: usize, a: usize) -> error::Result<usize> {
    let mut ret = a;
    core::arch::asm!(
        "ecall",
        inout("a0") ret,
        in("a7") nr,
        clobber_abi("C"),
        options(nostack),
    );
    error::Error::demux(ret)
}

#[cfg(all(feature = "userspace", target_arch = "riscv64"))]
/// Invoke a syscall with two arguments (`a0`, `a1`).
pub unsafe fn syscall2(nr: usize, a: usize, b: usize) -> error::Result<usize> {
    let mut ret = a;
    core::arch::asm!(
        "ecall",
        inout("a0") ret,
        in("a1") b,
        in("a7") nr,
        clobber_abi("C"),
        options(nostack),
    );
    error::Error::demux(ret)
}

#[cfg(all(feature = "userspace", target_arch = "riscv64"))]
/// Invoke a syscall with three arguments (`a0`, `a1`, `a2`).
pub unsafe fn syscall3(nr: usize, a: usize, b: usize, c: usize) -> error::Result<usize> {
    let mut ret = a;
    core::arch::asm!(
        "ecall",
        inout("a0") ret,
        in("a1") b,
        in("a2") c,
        in("a7") nr,
        clobber_abi("C"),
        options(nostack),
    );
    error::Error::demux(ret)
}

#[cfg(all(feature = "userspace", target_arch = "riscv64"))]
/// Invoke a syscall with four arguments (`a0` .. `a3`).
pub unsafe fn syscall4(nr: usize, a: usize, b: usize, c: usize, d: usize) -> error::Result<usize> {
    let mut ret = a;
    core::arch::asm!(
        "ecall",
        inout("a0") ret,
        in("a1") b,
        in("a2") c,
        in("a3") d,
        in("a7") nr,
        clobber_abi("C"),
        options(nostack),
    );
    error::Error::demux(ret)
}

#[cfg(all(feature = "userspace", target_arch = "riscv64"))]
/// Invoke a syscall with five arguments (`a0` .. `a4`).
pub unsafe fn syscall5(
    nr: usize,
    a: usize,
    b: usize,
    c: usize,
    d: usize,
    e: usize,
) -> error::Result<usize> {
    let mut ret = a;
    core::arch::asm!(
        "ecall",
        inout("a0") ret,
        in("a1") b,
        in("a2") c,
        in("a3") d,
        in("a4") e,
        in("a7") nr,
        clobber_abi("C"),
        options(nostack),
    );
    error::Error::demux(ret)
}

#[cfg(all(feature = "userspace", target_arch = "riscv64"))]
/// Invoke a syscall with six arguments (`a0` .. `a5`).
pub unsafe fn syscall6(
    nr: usize,
    a: usize,
    b: usize,
    c: usize,
    d: usize,
    e: usize,
    f: usize,
) -> error::Result<usize> {
    let mut ret = a;
    core::arch::asm!(
        "ecall",
        inout("a0") ret,
        in("a1") b,
        in("a2") c,
        in("a3") d,
        in("a4") e,
        in("a5") f,
        in("a7") nr,
        clobber_abi("C"),
        options(nostack),
    );
    error::Error::demux(ret)
}

// ===========================================================================
// Userspace register contexts
// ===========================================================================

/// Integer register context saved on trap entry.
///
/// Field order follows the ELF psABI register numbering (x0..x31) so the
/// struct can be filled straight from a trap frame, followed by the two
/// supervisor CSRs needed to resume (`sepc`, `sstatus`).
#[derive(Copy, Clone, Debug, Default)]
#[repr(C)]
pub struct IntRegisters {
    pub zero: usize,
    pub ra: usize,
    pub sp: usize,
    pub gp: usize,
    pub tp: usize,
    pub t0: usize,
    pub t1: usize,
    pub t2: usize,
    pub s0: usize,
    pub s1: usize,
    pub a0: usize,
    pub a1: usize,
    pub a2: usize,
    pub a3: usize,
    pub a4: usize,
    pub a5: usize,
    pub a6: usize,
    pub a7: usize,
    pub s2: usize,
    pub s3: usize,
    pub s4: usize,
    pub s5: usize,
    pub s6: usize,
    pub s7: usize,
    pub s8: usize,
    pub s9: usize,
    pub s10: usize,
    pub s11: usize,
    pub t3: usize,
    pub t4: usize,
    pub t5: usize,
    pub t6: usize,
    pub sepc: usize,
    pub sstatus: usize,
}

impl Deref for IntRegisters {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        unsafe { slice::from_raw_parts(self as *const Self as *const u8, mem::size_of::<Self>()) }
    }
}

impl DerefMut for IntRegisters {
    fn deref_mut(&mut self) -> &mut [u8] {
        unsafe { slice::from_raw_parts_mut(self as *mut Self as *mut u8, mem::size_of::<Self>()) }
    }
}

/// Floating-point register context (`f0`..`f31`, `fcsr`).
#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct FloatRegisters {
    pub f: [u64; 32],
    pub fcsr: u32,
    pub _reserved: u32,
}

impl Deref for FloatRegisters {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        unsafe { slice::from_raw_parts(self as *const Self as *const u8, mem::size_of::<Self>()) }
    }
}

impl DerefMut for FloatRegisters {
    fn deref_mut(&mut self) -> &mut [u8] {
        unsafe { slice::from_raw_parts_mut(self as *mut Self as *mut u8, mem::size_of::<Self>()) }
    }
}

/// Environment register context.
///
/// RISC-V has no `fs`/`gs` segment bases: thread-local storage hangs off the
/// thread pointer (`tp`), which is the only environment register the ABI
/// defines, so it is the riscv64 counterpart of x86_64's `fsbase`.
#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct EnvRegisters {
    pub tp: u64,
}

impl Deref for EnvRegisters {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        unsafe { slice::from_raw_parts(self as *const Self as *const u8, mem::size_of::<Self>()) }
    }
}

impl DerefMut for EnvRegisters {
    fn deref_mut(&mut self) -> &mut [u8] {
        unsafe { slice::from_raw_parts_mut(self as *mut Self as *mut u8, mem::size_of::<Self>()) }
    }
}

/// Fault information: `kind` is the raw `scause`, `address` the faulting
/// address (`stval`); `code` carries the exception code (`scause & 0x7f`).
#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct Exception {
    pub kind: usize,
    pub code: usize,
    pub address: usize,
}

impl Deref for Exception {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        unsafe { slice::from_raw_parts(self as *const Self as *const u8, mem::size_of::<Self>()) }
    }
}

impl DerefMut for Exception {
    fn deref_mut(&mut self) -> &mut [u8] {
        unsafe { slice::from_raw_parts_mut(self as *mut Self as *mut u8, mem::size_of::<Self>()) }
    }
}

// ===========================================================================
// Pure ABI helpers (host-testable)
// ===========================================================================

/// Map a syscall number and up to six arguments onto the psABI register
/// assignment `(a7, [a0, a1, a2, a3, a4, a5, a6])`.
///
/// This is the pure description of the convention implemented by
/// [`syscall0`]..[`syscall6`]; keeping it as data lets the mapping be tested
/// on any host.
pub const fn encode_args(nr: usize, args: &[usize; 6]) -> (usize, [usize; 7]) {
    let regs = [args[0], args[1], args[2], args[3], args[4], args[5], 0];
    (nr, regs)
}

/// Reserved register indices in the psABI argument list.
pub const NR_REG: usize = 7;
pub const RET_REG: usize = 0;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn syscall_number_uses_a7_and_args_start_at_a0() {
        let (nr, regs) = encode_args(42, &[1, 2, 3, 4, 5, 6]);
        assert_eq!(nr, 42);
        assert_eq!(NR_REG, 7);
        assert_eq!(RET_REG, 0);
        assert_eq!(&regs[..6], &[1, 2, 3, 4, 5, 6]);
        assert_eq!(regs[6], 0);
    }

    #[test]
    fn int_register_context_covers_all_gprs_and_csrs() {
        // 32 GPRs + sepc + sstatus, one usize each.
        assert_eq!(core::mem::size_of::<IntRegisters>(), 34 * 8);
        assert_eq!(core::mem::size_of::<FloatRegisters>(), 32 * 8 + 8);
        assert!(core::mem::size_of::<EnvRegisters>() >= 8);
    }
}
