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

//! Userspace pointer validation for Strat9-OS.
//!
//! A `UserSlice` stores a user virtual range. Construction and every access
//! validate the active page tables while holding [`USER_COPY_LOCK`]. Address-
//! space mapping mutations take the same lock, so the validated translation
//! cannot change before the direct copy finishes.

use crate::{
    arch::xshim::{PageTableFlags, Translate, VirtAddr},
    sync::SpinLock,
    syscall::error::SyscallError,
};
use alloc::vec::Vec;

/// Serializes user-memory validation/copies with address-space mapping mutations.
///
/// Process-context only: never acquire this lock from an interrupt or softirq.
/// It is not reentrant; address-space `*_unlocked` helpers require it to be held.
pub(crate) static USER_COPY_LOCK: SpinLock<()> = SpinLock::new(());

/// Returns the lock shared by user copies and address-space mapping mutations.
pub(crate) fn user_copy_lock() -> &'static SpinLock<()> {
    &USER_COPY_LOCK
}

// ===========================================================================
// UserPod : marker trait for types safe to read/write via UserSlice
// ===========================================================================

/// Marker trait for types whose every bit pattern is valid (POD / plain old data).
///
/// This is an **unsafe** trait: implementors must guarantee that every possible
/// bit pattern of the type is a valid value. This prevents reading into bools,
/// enums with invalid discriminants, references, pointers, or other non-POD types.
///
/// # Implementors
///
/// Only implement this for types where *all* bit patterns are valid:
/// primitive integer types, `#[repr(C)]` structs of `UserPod` fields, etc.
/// Never implement this for `bool`, `char`, enums, references, or pointers.
pub unsafe trait UserPod: Copy + 'static {}

unsafe impl UserPod for u8 {}
unsafe impl UserPod for u16 {}
unsafe impl UserPod for u32 {}
unsafe impl UserPod for u64 {}
unsafe impl UserPod for i8 {}
unsafe impl UserPod for i16 {}
unsafe impl UserPod for i32 {}
unsafe impl UserPod for i64 {}
unsafe impl UserPod for usize {}
unsafe impl UserPod for isize {}

// ============================================================================
// UserAccessGuard : RAII guard for SMAP/AC stac/clac
// ============================================================================

/// RAII guard that disables Supervisor Mode Access Prevention (SMAP) on
/// creation and re-enables it on drop. Ensures AC is restored on all
/// code paths including panics and early returns.
pub struct UserAccessGuard {
    _private: (),
}

impl UserAccessGuard {
    /// Disable SMAP (set AC flag) and return a guard that will re-enable it on drop.
    #[inline]
    pub fn new() -> Self {
        crate::arch::stac();
        UserAccessGuard { _private: () }
    }
}

impl Drop for UserAccessGuard {
    #[inline]
    fn drop(&mut self) {
        crate::arch::clac();
    }
}

// UserAccessGuard is per-CPU state and must not be sent across threads.
impl !Send for UserAccessGuard {}
impl !Sync for UserAccessGuard {}

/// Exclusive upper bound of the user virtual range.
///
/// User mappings live in the canonical low half so they never share or mutate
/// the kernel half of a PML4/satp root. `new_user()` clones the kernel half
/// verbatim; allowing user page tables to place mappings above this bound
/// would walk shared kernel page tables and could alias kernel memory.
#[cfg(target_arch = "x86_64")]
pub const USER_SPACE_END: u64 = 0x0000_8000_0000_0000;
/// Exclusive upper bound of the canonical Sv39 low half.
#[cfg(target_arch = "riscv64")]
pub const USER_SPACE_END: u64 = 0x0000_0040_0000_0000;
#[cfg(not(any(target_arch = "x86_64", target_arch = "riscv64")))]
pub const USER_SPACE_END: u64 = 0x0000_8000_0000_0000;

/// Maximum length allowed for a single `UserSlice` (16 MiB).
///
/// Prevents a malicious userspace from causing the kernel to walk millions of
/// page-table entries or allocate huge kernel buffers.
pub const MAX_USER_SLICE_LEN: usize = 16 * 1024 * 1024;

/// Errors that can occur when constructing or using a `UserSlice`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserSliceError {
    /// The pointer is null.
    NullPointer,
    /// The region extends into or past kernel address space.
    KernelAddress,
    /// `base + len` overflows (wraps around the address space).
    Overflow,
    /// The region exceeds the maximum allowed length.
    TooLong,
    /// One or more pages in the region are not mapped.
    NotMapped,
    /// The mapping lacks the required permission (e.g. not writable).
    PermissionDenied,
    /// The slice is too small for the requested operation.
    InvalidSize,
}

impl From<UserSliceError> for SyscallError {
    /// Performs the from operation.
    fn from(e: UserSliceError) -> Self {
        match e {
            UserSliceError::NullPointer => SyscallError::Fault,
            UserSliceError::KernelAddress => SyscallError::Fault,
            UserSliceError::Overflow => SyscallError::Fault,
            UserSliceError::TooLong => SyscallError::InvalidArgument,
            UserSliceError::NotMapped => SyscallError::Fault,
            UserSliceError::PermissionDenied => SyscallError::Fault,
            UserSliceError::InvalidSize => SyscallError::InvalidArgument,
        }
    }
}

/// Permission requirements for a user memory region.
#[derive(Debug, Clone, Copy)]
enum Access {
    /// Read-only access (the kernel reads from userspace).
    Read,
    /// Write access (the kernel writes to userspace).
    Write,
}

fn required_flags(access: Access) -> PageTableFlags {
    match access {
        Access::Read => PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE,
        Access::Write => {
            PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE | PageTableFlags::WRITABLE
        }
    }
}

/// Validate the range before any page-table walk or allocation.
fn validate_user_range(base: u64, len: usize) -> Result<u64, UserSliceError> {
    if len == 0 {
        return Ok(base);
    }
    if base == 0 {
        return Err(UserSliceError::NullPointer);
    }
    if len > MAX_USER_SLICE_LEN {
        return Err(UserSliceError::TooLong);
    }
    let end = base
        .checked_add(len as u64)
        .ok_or(UserSliceError::Overflow)?;
    if base >= USER_SPACE_END || end > USER_SPACE_END {
        return Err(UserSliceError::KernelAddress);
    }
    Ok(end)
}

/// Validate a range while [`USER_COPY_LOCK`] is held.
fn validate_user_region_locked(
    base: u64,
    len: usize,
    access: Access,
) -> Result<(), UserSliceError> {
    let end = validate_user_range(base, len)?;
    if len == 0 {
        return Ok(());
    }
    check_pages_mapped(base, end, required_flags(access))
}

/// Walk the active page tables without allocating.
fn check_pages_mapped(
    base: u64,
    end: u64,
    required_flags: PageTableFlags,
) -> Result<(), UserSliceError> {
    #[cfg(target_arch = "x86_64")]
    use crate::x86_crate_shim::registers::control::Cr3;
    use crate::x86_crate_shim::structures::paging::{OffsetPageTable, PageTable};

    let hhdm = crate::memory::hhdm_offset();
    #[cfg(target_arch = "x86_64")]
    let l4_phys = Cr3::read().0.start_address().as_u64();
    #[cfg(target_arch = "riscv64")]
    let l4_phys = crate::arch::riscv64::paging::root_physical_address();
    #[cfg(not(any(target_arch = "x86_64", target_arch = "riscv64")))]
    let l4_phys = 0u64;
    if l4_phys == 0 {
        return Err(UserSliceError::NotMapped);
    }
    let l4_virt = VirtAddr::new(l4_phys.checked_add(hhdm).ok_or(UserSliceError::Overflow)?);
    // SAFETY: the HHDM maps the active page-table frame. The caller holds the
    // lock shared by every in-scope page-table mutation.
    let mapper = unsafe {
        OffsetPageTable::new(&mut *l4_virt.as_mut_ptr::<PageTable>(), VirtAddr::new(hhdm))
    };

    let first_page = base & !0xFFF;
    let last_page = (end - 1) & !0xFFF;
    let mut page = first_page;
    loop {
        use crate::arch::xshim::TranslateResult;
        #[cfg(target_arch = "riscv64")]
        let translated = mapper
            .translate(VirtAddr::new(page))
            .unwrap_or(TranslateResult::NotMapped);
        #[cfg(target_arch = "x86_64")]
        let translated = mapper.translate(VirtAddr::new(page));

        match translated {
            TranslateResult::Mapped { flags, .. } => {
                if !flags.contains(required_flags) {
                    return Err(UserSliceError::PermissionDenied);
                }
            }
            TranslateResult::NotMapped | TranslateResult::InvalidFrameAddress(_) => {
                return Err(UserSliceError::NotMapped);
            }
        }

        if page == last_page {
            break;
        }
        page += 4096;
    }
    Ok(())
}

fn copy_to_user(ptr: u64, len: usize, dest: &mut [u8]) -> usize {
    let _lock = user_copy_lock().lock();
    let count = core::cmp::min(len, dest.len());
    if validate_user_region_locked(ptr, count, Access::Read).is_err() || count == 0 {
        return 0;
    }

    let _guard = UserAccessGuard::new();
    // SAFETY: the active mapping is stable under USER_COPY_LOCK, and the
    // destination is a valid kernel slice disjoint from the user range.
    unsafe {
        core::ptr::copy_nonoverlapping(ptr as *const u8, dest.as_mut_ptr(), count);
    }
    count
}

fn copy_from_user(ptr: u64, len: usize, offset: usize, src: &[u8]) -> usize {
    let _lock = user_copy_lock().lock();
    if offset >= len || src.is_empty() {
        return 0;
    }
    let count = core::cmp::min(src.len(), len - offset);
    let Some(dst) = ptr.checked_add(offset as u64) else {
        return 0;
    };
    if validate_user_region_locked(dst, count, Access::Write).is_err() {
        return 0;
    }

    let _guard = UserAccessGuard::new();
    // SAFETY: the destination mapping is stable under USER_COPY_LOCK, and the
    // source is a valid kernel slice disjoint from the user range.
    unsafe {
        core::ptr::copy_nonoverlapping(src.as_ptr(), dst as *mut u8, count);
    }
    count
}

// ============================================================================
// UserSliceRead : validated read-only access to user memory
// ============================================================================

/// A user-space range revalidated under [`USER_COPY_LOCK`] before each read.
pub struct UserSliceRead {
    ptr: u64,
    len: usize,
}

impl UserSliceRead {
    /// Create a new validated read-only user slice.
    pub fn new(ptr: u64, len: usize) -> Result<Self, UserSliceError> {
        let _lock = user_copy_lock().lock();
        validate_user_region_locked(ptr, len, Access::Read)?;
        Ok(Self { ptr, len })
    }

    /// The length of the validated region in bytes.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether the region is empty (zero length).
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Copy user data into a kernel-owned `Vec<u8>`.
    ///
    /// Allocation happens before [`USER_COPY_LOCK`] is acquired. Returns an
    /// error if revalidation fails or the copy is incomplete.
    pub fn read_to_vec(&self) -> Result<Vec<u8>, UserSliceError> {
        if self.len == 0 {
            return Ok(Vec::new());
        }
        // Validate before allocating up to MAX_USER_SLICE_LEN bytes so an
        // invalid/unmapped pointer cannot force repeated large kernel heap
        // allocations just to fail the copy.
        {
            let _lock = user_copy_lock().lock();
            if validate_user_region_locked(self.ptr, self.len, Access::Read).is_err() {
                return Err(UserSliceError::NotMapped);
            }
        }
        let mut buf = alloc::vec![0u8; self.len];
        if self.copy_to(&mut buf) != self.len {
            return Err(UserSliceError::NotMapped);
        }
        Ok(buf)
    }

    /// Copy user data into a kernel buffer.
    ///
    /// Copies `min(self.len, dest.len())` bytes and returns how many were copied.
    pub fn copy_to(&self, dest: &mut [u8]) -> usize {
        copy_to_user(self.ptr, self.len, dest)
    }

    /// Read a single byte from the user slice at the given offset.
    pub fn read_u8(&self, offset: usize) -> Result<u8, UserSliceError> {
        let _lock = user_copy_lock().lock();
        if offset >= self.len {
            return Err(UserSliceError::InvalidSize);
        }
        let ptr = self
            .ptr
            .checked_add(offset as u64)
            .ok_or(UserSliceError::Overflow)?;
        validate_user_region_locked(ptr, 1, Access::Read)?;

        let _guard = UserAccessGuard::new();
        // SAFETY: the byte's mapping is stable under USER_COPY_LOCK.
        Ok(unsafe { core::ptr::read_unaligned(ptr as *const u8) })
    }

    /// Read a u64 from the user slice at the given offset.
    pub fn read_u64(&self, offset: usize) -> Result<u64, UserSliceError> {
        let _lock = user_copy_lock().lock();
        if offset.checked_add(8).is_none_or(|end| end > self.len) {
            return Err(UserSliceError::InvalidSize);
        }
        let ptr = self
            .ptr
            .checked_add(offset as u64)
            .ok_or(UserSliceError::Overflow)?;
        validate_user_region_locked(ptr, 8, Access::Read)?;

        let _guard = UserAccessGuard::new();
        // SAFETY: the eight-byte mapping is stable under USER_COPY_LOCK.
        Ok(unsafe { core::ptr::read_unaligned(ptr as *const u64) })
    }

    /// Read a value of type T from the start of the user slice.
    pub fn read_val<T: UserPod>(&self) -> Result<T, UserSliceError> {
        let _lock = user_copy_lock().lock();
        let size = core::mem::size_of::<T>();
        if size > self.len {
            return Err(UserSliceError::InvalidSize);
        }
        validate_user_region_locked(self.ptr, size, Access::Read)?;
        if size == 0 {
            // SAFETY: a zero-sized value needs no bytes from user memory.
            return Ok(unsafe { core::mem::MaybeUninit::<T>::uninit().assume_init() });
        }

        let _guard = UserAccessGuard::new();
        // SAFETY: T: UserPod guarantees all bit patterns are valid, and the
        // mapping is stable under USER_COPY_LOCK for the whole value.
        Ok(unsafe { core::ptr::read_unaligned(self.ptr as *const T) })
    }

    /// Get the raw pointer (for logging/debugging only).
    pub fn as_ptr(&self) -> u64 {
        self.ptr
    }
}

// ============================================================================
// UserSliceWrite : validated write access to user memory
// ============================================================================

/// A user-space range revalidated under [`USER_COPY_LOCK`] before each write.
pub struct UserSliceWrite {
    ptr: u64,
    len: usize,
}

impl UserSliceWrite {
    /// Create a new validated writable user slice.
    pub fn new(ptr: u64, len: usize) -> Result<Self, UserSliceError> {
        let _lock = user_copy_lock().lock();
        validate_user_region_locked(ptr, len, Access::Write)?;
        Ok(Self { ptr, len })
    }

    /// The length of the validated region in bytes.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether the region is empty (zero length).
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Copy kernel data into user memory.
    ///
    /// Copies `min(src.len(), self.len)` bytes and returns how many were copied.
    pub fn copy_from(&self, src: &[u8]) -> usize {
        self.copy_from_offset(0, src)
    }

    /// Copy kernel data at a byte offset in the user region.
    pub fn copy_from_offset(&self, offset: usize, src: &[u8]) -> usize {
        copy_from_user(self.ptr, self.len, offset, src)
    }

    /// Zero-fill the user memory region.
    pub fn zero(&self) {
        let _lock = user_copy_lock().lock();
        if validate_user_region_locked(self.ptr, self.len, Access::Write).is_err() || self.len == 0
        {
            return;
        }

        let _guard = UserAccessGuard::new();
        // SAFETY: the whole mapping is stable under USER_COPY_LOCK.
        unsafe {
            core::ptr::write_bytes(self.ptr as *mut u8, 0, self.len);
        }
    }

    /// Get the raw pointer (for logging/debugging only).
    pub fn as_ptr(&self) -> u64 {
        self.ptr
    }
}

// ============================================================================
// UserSliceReadWrite : validated read+write access to user memory
// ============================================================================

/// A user-space range revalidated under [`USER_COPY_LOCK`] before each access.
pub struct UserSliceReadWrite {
    ptr: u64,
    len: usize,
}

impl UserSliceReadWrite {
    /// Create a new validated read-write user slice.
    pub fn new(ptr: u64, len: usize) -> Result<Self, UserSliceError> {
        let _lock = user_copy_lock().lock();
        validate_user_region_locked(ptr, len, Access::Write)?;
        Ok(Self { ptr, len })
    }

    /// The length of the validated region in bytes.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether the region is empty (zero length).
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Copy user data into a kernel buffer.
    pub fn copy_to(&self, dest: &mut [u8]) -> usize {
        copy_to_user(self.ptr, self.len, dest)
    }

    /// Copy kernel data into user memory.
    pub fn copy_from(&self, src: &[u8]) -> usize {
        copy_from_user(self.ptr, self.len, 0, src)
    }

    /// Write a value of type T to the start of the user slice.
    pub fn write_val<T: UserPod>(&self, val: &T) -> Result<(), UserSliceError> {
        let _lock = user_copy_lock().lock();
        let size = core::mem::size_of::<T>();
        if size > self.len {
            return Err(UserSliceError::InvalidSize);
        }
        validate_user_region_locked(self.ptr, size, Access::Write)?;
        if size == 0 {
            return Ok(());
        }

        let _guard = UserAccessGuard::new();
        // SAFETY: T: UserPod permits copying all of its bytes, and the mapping
        // is stable under USER_COPY_LOCK for the whole value.
        unsafe {
            core::ptr::write_unaligned(self.ptr as *mut T, *val);
        }
        Ok(())
    }

    /// Get the raw pointer (for logging/debugging only).
    pub fn as_ptr(&self) -> u64 {
        self.ptr
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_to_vec_zero_length_is_empty() -> Result<(), UserSliceError> {
        let slice = UserSliceRead { ptr: 0, len: 0 };
        let bytes = slice.read_to_vec()?;
        assert!(bytes.is_empty());
        Ok(())
    }

    #[test]
    fn read_to_vec_reports_failed_revalidation() {
        let slice = UserSliceRead { ptr: 0, len: 1 };
        assert_eq!(slice.read_to_vec(), Err(UserSliceError::NotMapped));
    }

    #[test]
    fn range_validation_rejects_overflow_and_oversized_regions() {
        assert_eq!(validate_user_range(0, 0), Ok(0));
        assert_eq!(
            validate_user_range(u64::MAX, 2),
            Err(UserSliceError::Overflow)
        );
        assert_eq!(
            validate_user_range(0x1000, MAX_USER_SLICE_LEN + 1),
            Err(UserSliceError::TooLong)
        );
        assert_eq!(
            validate_user_range(USER_SPACE_END - 1, 1),
            Ok(USER_SPACE_END)
        );
        assert_eq!(
            validate_user_range(USER_SPACE_END, 1),
            Err(UserSliceError::KernelAddress)
        );
        assert_eq!(
            validate_user_range(0xFFFF_8000_0000_0000, 1),
            Err(UserSliceError::KernelAddress)
        );
    }
}
