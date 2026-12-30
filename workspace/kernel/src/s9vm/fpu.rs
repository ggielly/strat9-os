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

//! s9vm : host/guest FPU and SIMD state switching around a guest entry.
//!
//! Neither VT-x nor AMD-V switches x87/SSE/AVX state: after `vmrun`/`vmlaunch`
//! the registers hold whatever the guest left. The kernel switches FPU state
//! only at task context switches, so a guest entered from a syscall would
//! destroy the calling task's live SIMD registers, and the host would destroy
//! the guest's between two exits. [`FpuSwitch`] saves the host state, loads the
//! guest's, and does the opposite on the way out.
//!
//! The XCR0 of the guest can differ from the host's (AMD-V runs the guest with
//! the real XCR0). It is switched together with the state it describes.

use alloc::vec::Vec;

use super::snapshot::FpuStateSnapshot;
use super::svm_state::validate_xcr0;

/// FPU switching errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FpuError {
    /// The save areas could not be allocated.
    OutOfMemory,
}

/// `XCR0.SSE`.
const XCR0_SSE: u64 = 1 << 1;

/// XCR0 components whose `XSETBV` rules [`validate_xcr0`] fully models:
/// x87, SSE, AVX and the AVX-512 components.
///
/// Newer component families (PKRU, AMX, APX, ...) have dependency rules the
/// validator does not encode, and [`FpuSwitch::enter`] executes the real
/// `XSETBV` in kernel mode: a value the hardware rejects would fault the
/// kernel. They stay disabled until the validator (and the state switching)
/// covers them.
const VALIDATED_XCR0: u64 = 0xFF;

/// Reset value of the x87 control word: every exception masked, 64-bit
/// precision.
const X87_CONTROL_RESET: u16 = 0x037F;

/// One 64-byte unit, so a `Vec` of them is 64-byte aligned (XSAVE alignment).
#[repr(C, align(64))]
#[derive(Clone, Copy)]
struct Chunk([u8; 64]);

/// A zero-initialized, 64-byte aligned XSAVE/FXSAVE area.
///
/// Zero is a valid initial image: a null `XSTATE_BV` means "init state", and
/// the XSAVE header must stay zero beyond the bytes `xsave` writes. The x87
/// control word and `MXCSR` are pre-set to their reset values since zeros
/// would unmask every x87 and SIMD exception.
struct FpuArea {
    chunks: Vec<Chunk>,
}

impl FpuArea {
    fn new(bytes: usize) -> Result<Self, FpuError> {
        let count = bytes.div_ceil(64);
        let mut chunks = Vec::new();
        chunks
            .try_reserve_exact(count)
            .map_err(|_| FpuError::OutOfMemory)?;
        chunks.resize(count, Chunk([0; 64]));
        let mut area = Self { chunks };
        area.reset();
        Ok(area)
    }

    /// Restores the architectural reset image.
    fn reset(&mut self) {
        for chunk in &mut self.chunks {
            chunk.0 = [0; 64];
        }
        // The legacy area is restored as-is by `fxrstor64`, so the x87 control
        // word and MXCSR must both carry their reset values: a zero control
        // word would unmask every x87 exception, and a zero MXCSR every SIMD
        // exception. (XRSTOR also honours these bytes when XSTATE_BV is clear.)
        self.chunks[0].0[0..2].copy_from_slice(&X87_CONTROL_RESET.to_le_bytes());
        // MXCSR lives at byte 24 of both the FXSAVE and XSAVE legacy areas.
        self.chunks[0].0[24..28].copy_from_slice(&0x1F80u32.to_le_bytes());
    }

    fn ptr(&mut self) -> *mut u8 {
        self.chunks.as_mut_ptr().cast()
    }

    /// Clears the `XSTATE_BV` bits (XSAVE header, byte 512) that `allowed`
    /// does not contain. `xrstor` raises `#GP` when `XSTATE_BV` names a
    /// component that XCR0 disables, which happens if the guest narrows its
    /// XCR0 after an image was saved under the wider one.
    fn mask_xstate_bv(&mut self, allowed: u64) {
        // Byte 512 is the first byte of chunk 8 (512 / 64).
        if let Some(chunk) = self.chunks.get_mut(8) {
            let mut raw = [0u8; 8];
            raw.copy_from_slice(&chunk.0[0..8]);
            let masked = u64::from_le_bytes(raw) & allowed;
            chunk.0[0..8].copy_from_slice(&masked.to_le_bytes());
        }
    }
}

/// Saves the FPU/SIMD state of the current CPU into `area`.
///
/// # Safety
/// `area` must be 64-byte aligned and large enough for the current XCR0.
unsafe fn save(area: *mut u8, xsave: bool) {
    // SAFETY: function contract; the requested-feature mask is ANDed with XCR0
    // by the hardware.
    unsafe {
        if xsave {
            core::arch::asm!(
                "xsave64 [{area}]",
                area = in(reg) area,
                in("eax") u32::MAX,
                in("edx") u32::MAX,
                options(nostack),
            );
        } else {
            core::arch::asm!("fxsave64 [{area}]", area = in(reg) area, options(nostack));
        }
    }
}

/// Restores the FPU/SIMD state of the current CPU from `area`.
///
/// # Safety
/// `area` must hold an image produced by [`save`] (or the pristine zero image)
/// under the same XCR0.
unsafe fn restore(area: *mut u8, xsave: bool) {
    // SAFETY: function contract.
    unsafe {
        if xsave {
            core::arch::asm!(
                "xrstor64 [{area}]",
                area = in(reg) area,
                in("eax") u32::MAX,
                in("edx") u32::MAX,
                options(nostack),
            );
        } else {
            core::arch::asm!("fxrstor64 [{area}]", area = in(reg) area, options(nostack));
        }
    }
}

/// Proof that [`FpuSwitch::enter`] ran, carrying the host XCR0 to restore.
#[must_use = "pass it to FpuSwitch::leave"]
pub struct HostFpu {
    host_xcr0: u64,
}

/// Host and guest FPU/SIMD state of one vCPU.
pub struct FpuSwitch {
    host: FpuArea,
    guest: FpuArea,
    uses_xsave: bool,
    /// XCR0 bits the host supports (upper bound for the guest).
    supported_xcr0: u64,
    /// XCR0 the guest believes it has; `0` = follow the host's XCR0.
    guest_xcr0: u64,
}

impl FpuSwitch {
    /// Allocates the two save areas.
    pub fn new() -> Result<Self, FpuError> {
        let uses_xsave = crate::arch::x86_64::cpuid::host_uses_xsave();
        let (bytes, supported_xcr0) = if uses_xsave {
            let info = crate::arch::x86_64::cpuid::host();
            (info.xsave_size_max.max(576), info.supported_xcr0)
        } else {
            (512, 1)
        };
        Ok(Self {
            host: FpuArea::new(bytes)?,
            guest: FpuArea::new(bytes)?,
            uses_xsave,
            supported_xcr0,
            guest_xcr0: 0,
        })
    }

    /// Whether the host can execute the XSAVE-family instructions.
    pub const fn uses_xsave(&self) -> bool {
        self.uses_xsave
    }

    /// XCR0 components supported by the host.
    pub const fn supported_xcr0(&self) -> u64 {
        self.supported_xcr0
    }

    /// XCR0 as seen by the guest (`None` while it follows the host's).
    pub fn guest_xcr0(&self) -> Option<u64> {
        (self.guest_xcr0 != 0).then_some(self.guest_xcr0)
    }

    /// Captures the guest XSAVE/FPU image and its XCR0.
    pub fn snapshot(&self) -> FpuStateSnapshot {
        let mut image = Vec::with_capacity(self.guest.chunks.len() * 64);
        for chunk in &self.guest.chunks {
            image.extend_from_slice(&chunk.0);
        }
        FpuStateSnapshot {
            guest_xcr0: self.guest_xcr0,
            image,
        }
    }

    /// Restores the guest XSAVE/FPU image and XCR0. Returns `false`, changing
    /// nothing, when the image is invalid or does not fit this host's area.
    pub fn restore(&mut self, snapshot: &FpuStateSnapshot) -> bool {
        if snapshot.validate().is_err() {
            return false;
        }
        if snapshot.guest_xcr0 != 0
            && !validate_xcr0(snapshot.guest_xcr0, self.supported_xcr0 & VALIDATED_XCR0)
        {
            return false;
        }
        if snapshot.image.is_empty() {
            self.guest.reset();
        } else if snapshot.image.len() == self.guest.chunks.len() * 64 {
            for (chunk, bytes) in self.guest.chunks.iter_mut().zip(snapshot.image.chunks_exact(64))
            {
                chunk.0.copy_from_slice(bytes);
            }
        } else {
            return false;
        }
        self.guest_xcr0 = snapshot.guest_xcr0;
        true
    }

    /// Sets the guest XCR0 after an `xsetbv`. Returns `false`, changing
    /// nothing, when the value is architecturally invalid or unsupported.
    ///
    /// Only the components `validate_xcr0` fully models are accepted (see
    /// `VALIDATED_XCR0`): the value is later programmed with a real `XSETBV`
    /// in kernel context, where a hardware rejection would be a kernel fault.
    pub fn set_guest_xcr0(&mut self, value: u64) -> bool {
        if !validate_xcr0(value, self.supported_xcr0 & VALIDATED_XCR0) {
            return false;
        }
        self.guest_xcr0 = value;
        true
    }

    /// XCR0 programmed while the guest runs.
    ///
    /// `SSE` is always included: the XMM registers must be switched even when
    /// the guest never enabled them in XCR0, otherwise the host's XMM contents
    /// would be visible to (and clobbered by) the guest.
    fn hardware_guest_xcr0(&self, host_xcr0: u64) -> u64 {
        if self.guest_xcr0 == 0 {
            host_xcr0
        } else {
            self.guest_xcr0 | XCR0_SSE
        }
    }

    /// Saves the host state, then loads the guest's (and its XCR0).
    ///
    /// # Safety
    /// Local interrupts must be disabled from this call until the matching
    /// [`Self::leave`]: a context switch in between would save the guest state
    /// into the interrupted task's area.
    pub unsafe fn enter(&mut self) -> HostFpu {
        let host_xcr0 = if self.uses_xsave {
            crate::arch::x86_64::xgetbv(0)
        } else {
            1
        };
        let guest_xcr0 = self.hardware_guest_xcr0(host_xcr0);
        if self.uses_xsave {
            // The guest image may have been saved under a wider XCR0 (the
            // guest narrowed it, or the host XCR0 differs from the last
            // entry's: the scheduler switches it per task).
            self.guest.mask_xstate_bv(guest_xcr0);
        }
        // SAFETY: function contract; both areas are 64-byte aligned and sized
        // for the largest XCR0, and each image is saved/restored under the
        // XCR0 it was produced with.
        unsafe {
            save(self.host.ptr(), self.uses_xsave);
            // `guest_xcr0` only contains components accepted by
            // `set_guest_xcr0`, that is the ones `validate_xcr0` fully
            // models. The `xsetbv` is still not fault-contained: extending
            // the guest mask to a new component family requires extending
            // the validator first.
            if self.uses_xsave && guest_xcr0 != host_xcr0 {
                crate::arch::x86_64::xsetbv(0, guest_xcr0);
            }
            restore(self.guest.ptr(), self.uses_xsave);
        }
        HostFpu { host_xcr0 }
    }

    /// Saves the guest state, then restores the host's (and its XCR0).
    ///
    /// # Safety
    /// Same as [`Self::enter`]; `token` must come from the matching `enter`.
    pub unsafe fn leave(&mut self, token: HostFpu) {
        // SAFETY: function contract.
        unsafe {
            save(self.guest.ptr(), self.uses_xsave);
            if self.uses_xsave {
                // Restore unconditionally: the host XCR0 is execution context,
                // not an optimization hint, and may change across migrations.
                crate::arch::x86_64::xsetbv(0, token.host_xcr0);
            }
            restore(self.host.ptr(), self.uses_xsave);
        }
    }
}
