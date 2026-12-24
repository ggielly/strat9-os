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

//! Memory-management syscall handlers: mmap, munmap, brk.
//!
//! Implements:
//!  - [`sys_mmap`]   – map anonymous virtual memory (SYS_MMAP = 100)
//!  - [`sys_munmap`] – unmap a virtual memory range (SYS_MUNMAP = 101)
//!  - [`sys_brk`]    – set / query the program break / heap top (SYS_BRK = 102)
//!  - [`sys_mremap`] – resize/remap an existing region (SYS_MREMAP = 103)
//!  - [`sys_mprotect`] – change page permissions (SYS_MPROTECT = 104)

use crate::{
    arch::xshim::VirtAddr,
    memory::address_space::{VmaFlags, VmaType},
    process::current_task_clone,
    syscall::error::SyscallError,
};
use core::sync::atomic::Ordering;
use strat9_abi::data::MemoryRegionInfo as MemoryRegionInfoAbi;

// ================================================================================
// Virtual address layout constants
// ================================================================================

/// Base virtual address for the heap (`brk`-managed region).
pub const BRK_BASE: u64 = 0x0000_0000_2000_0000; // 512 MiB

/// Initial hint address for anonymous `mmap` allocations.
pub const MMAP_BASE: u64 = 0x0000_0000_6000_0000; // 1.5 GiB

/// Exclusive upper bound of the canonical user-space address range.
const USER_SPACE_END: u64 = crate::memory::userslice::USER_SPACE_END;

// ================================================================================
// PROT flags (arg3 of mmap)
// ================================================================================

const PROT_READ: u32 = 1 << 0;
const PROT_WRITE: u32 = 1 << 1;
const PROT_EXEC: u32 = 1 << 2;

// ================================================================================
// MAP flags (arg4 of mmap)
// ================================================================================

const MAP_SHARED: u32 = 1 << 0;
const MAP_PRIVATE: u32 = 1 << 1;
const MAP_FIXED: u32 = 1 << 4;
const MAP_ANONYMOUS: u32 = 1 << 5;
const MAP_HUGETLB: u32 = 0x0004_0000; // Linux MAP_HUGETLB
const MAP_FIXED_NOREPLACE: u32 = 1 << 20; // Linux-compatible extension bit.
                                          // Advisory hints accepted for Linux compatibility (no kernel effect here).
const MAP_SHARED_HINTS: u32 = 0x0000_0040  // MAP_32BIT / native MAP_NORESERVE
    | 0x0000_0100 // MAP_GROWSDOWN
    | 0x0000_2000 // MAP_LOCKED
    | 0x0000_4000 // MAP_NORESERVE
    | 0x0000_8000 // MAP_POPULATE
    | 0x0002_0000; // MAP_STACK

const MREMAP_MAYMOVE: u64 = 1 << 0;

// ================================================================================
// Helpers
// ================================================================================

/// Round `addr` up to the nearest 4 KiB page boundary.
#[inline]
fn page_align_up(addr: u64) -> Option<u64> {
    addr.checked_add(4095).map(|v| v & !4095u64)
}

/// Round `addr` up to the nearest 2 MiB boundary.
#[inline]
fn huge_page_align_up(addr: u64) -> Option<u64> {
    addr.checked_add((2 * 1024 * 1024) - 1)
        .map(|v| v & !((2 * 1024 * 1024) - 1))
}

/// Whether `[start, start + len)` fits in the user address space without
/// wrapping.
#[inline]
fn range_fits_user_space(start: u64, len: u64) -> bool {
    if len == 0 {
        return true;
    }
    match start.checked_add(len) {
        Some(end) => start < USER_SPACE_END && end <= USER_SPACE_END,
        None => false,
    }
}

/// Convert a page count / aligned length pair into a `usize`.
#[inline]
fn page_count(len_aligned: u64, page_bytes: u64) -> Result<usize, SyscallError> {
    if len_aligned == 0 || page_bytes == 0 {
        return Err(SyscallError::InvalidArgument);
    }
    usize::try_from(len_aligned / page_bytes).map_err(|_| SyscallError::InvalidArgument)
}

/// Convert POSIX protection flags to `VmaFlags`.
fn prot_to_vma_flags(prot: u32) -> VmaFlags {
    VmaFlags {
        readable: prot & PROT_READ != 0,
        writable: prot & PROT_WRITE != 0,
        executable: prot & PROT_EXEC != 0,
        user_accessible: true,
    }
}

/// Convert `VmaFlags` into ABI protection bits.
fn vma_flags_to_prot(flags: VmaFlags) -> u32 {
    (if flags.readable { PROT_READ } else { 0 })
        | (if flags.writable { PROT_WRITE } else { 0 })
        | (if flags.executable { PROT_EXEC } else { 0 })
}

// ================================================================================
// sys_mmap
// ================================================================================

/// Map the frames of a scheme-backed surface into the caller (`MAP_SHARED`).
///
/// Used by `/dev/vasistas/<id>.<screen>`: the display scheme owns the
/// frame-backed surface and exposes its physical pages through
/// `Scheme::mmap_frames`. The mapping is writable by the display client, so
/// pixels are written once, with no per-frame copy into the kernel.
fn map_shared_file(
    fd_raw: u64,
    addr: u64,
    len: u64,
    prot: u32,
    flags: u32,
    offset: u64,
) -> Result<u64, SyscallError> {
    if len == 0 || offset != 0 {
        return Err(SyscallError::InvalidArgument);
    }
    if prot & !(PROT_READ | PROT_WRITE | PROT_EXEC) != 0 {
        return Err(SyscallError::InvalidArgument);
    }
    if flags & MAP_HUGETLB != 0 {
        return Err(SyscallError::InvalidArgument);
    }

    let task = current_task_clone().ok_or(SyscallError::Fault)?;
    let fd = u32::try_from(fd_raw).map_err(|_| SyscallError::BadHandle)?;
    let open_file = { task.process.fd_table.lock().get(fd)? };
    let mapping = open_file
        .scheme()
        .mmap_frames(open_file.file_id())
        .ok_or(SyscallError::NotImplemented)?;
    if mapping.frames.is_empty() || mapping.len == 0 {
        return Err(SyscallError::NotImplemented);
    }

    let page_bytes = 4096u64;
    let page_count = mapping.frames.len();
    let map_len = (page_count as u64)
        .checked_mul(page_bytes)
        .ok_or(SyscallError::InvalidArgument)?;
    if len > map_len {
        return Err(SyscallError::InvalidArgument);
    }

    let addr_space = task.process.address_space_arc();
    let fixed = flags & (MAP_FIXED | MAP_FIXED_NOREPLACE) != 0;
    if fixed && flags & MAP_FIXED != 0 && flags & MAP_FIXED_NOREPLACE != 0 {
        return Err(SyscallError::InvalidArgument);
    }
    let target = if fixed {
        if addr % page_bytes != 0 || addr == 0 {
            return Err(SyscallError::InvalidArgument);
        }
        if !range_fits_user_space(addr, map_len) {
            return Err(SyscallError::InvalidArgument);
        }
        if flags & MAP_FIXED_NOREPLACE != 0 {
            if addr_space.has_mapping_in_range(addr, map_len) {
                return Err(SyscallError::AlreadyExists);
            }
        } else {
            addr_space
                .unmap_range(addr, map_len)
                .map_err(|_| SyscallError::InvalidArgument)?;
        }
        addr
    } else {
        let hint = if addr != 0 {
            addr
        } else {
            task.process.mmap_hint.load(Ordering::Relaxed)
        };
        addr_space
            .find_free_vma_range(
                hint,
                page_count,
                crate::memory::address_space::VmaPageSize::Small,
            )
            .or_else(|| {
                addr_space.find_free_vma_range(
                    crate::kaslr::mmap_base(),
                    page_count,
                    crate::memory::address_space::VmaPageSize::Small,
                )
            })
            .ok_or(SyscallError::OutOfMemory)?
    };

    addr_space
        .map_shared_frames_with_cap_ids(
            target,
            &mapping.frames,
            None,
            prot_to_vma_flags(prot),
            VmaType::Anonymous,
        )
        .map_err(|_| SyscallError::OutOfMemory)?;

    if !fixed {
        let _ = task
            .process
            .mmap_hint
            .fetch_max(target.saturating_add(map_len), Ordering::Relaxed);
    }

    log::trace!(
        "sys_mmap: shared surface {:#x}..{:#x} ({} pages, fd={})",
        target,
        target + map_len,
        page_count,
        fd
    );
    Ok(target)
}

/// Map physical pages exposed by a Linux io_uring fd (`IORING_OFF_*`).
/// Returns `Ok(None)` when `fd` is not an io_uring fd.
fn map_uring_frames(
    fd: u32,
    addr: u64,
    len: u64,
    prot: u32,
    flags: u32,
    offset: u64,
) -> Result<Option<u64>, SyscallError> {
    let Some((frames, caps)) = crate::syscall::linux_io_uring::mmap_frames(fd, offset, len)? else {
        return Ok(None);
    };
    if len == 0 || frames.is_empty() {
        return Err(SyscallError::InvalidArgument);
    }
    if flags & MAP_SHARED == 0 || flags & MAP_PRIVATE != 0 {
        return Err(SyscallError::InvalidArgument);
    }
    if prot & !(PROT_READ | PROT_WRITE | PROT_EXEC) != 0 || flags & MAP_HUGETLB != 0 {
        return Err(SyscallError::InvalidArgument);
    }
    let page_bytes = 4096u64;
    let page_count = frames.len();
    let map_len = (page_count as u64)
        .checked_mul(page_bytes)
        .ok_or(SyscallError::InvalidArgument)?;
    if len > map_len {
        return Err(SyscallError::InvalidArgument);
    }
    let task = current_task_clone().ok_or(SyscallError::Fault)?;
    let addr_space = task.process.address_space_arc();
    let fixed = flags & (MAP_FIXED | MAP_FIXED_NOREPLACE) != 0;
    if fixed && flags & MAP_FIXED != 0 && flags & MAP_FIXED_NOREPLACE != 0 {
        return Err(SyscallError::InvalidArgument);
    }
    let target = if fixed {
        if addr % page_bytes != 0 || addr == 0 {
            return Err(SyscallError::InvalidArgument);
        }
        if !range_fits_user_space(addr, map_len) {
            return Err(SyscallError::InvalidArgument);
        }
        if flags & MAP_FIXED_NOREPLACE != 0 {
            if addr_space.has_mapping_in_range(addr, map_len) {
                return Err(SyscallError::AlreadyExists);
            }
        } else {
            addr_space
                .unmap_range(addr, map_len)
                .map_err(|_| SyscallError::InvalidArgument)?;
        }
        addr
    } else {
        let hint = if addr != 0 {
            addr
        } else {
            task.process.mmap_hint.load(Ordering::Relaxed)
        };
        addr_space
            .find_free_vma_range(
                hint,
                page_count,
                crate::memory::address_space::VmaPageSize::Small,
            )
            .or_else(|| {
                addr_space.find_free_vma_range(
                    crate::kaslr::mmap_base(),
                    page_count,
                    crate::memory::address_space::VmaPageSize::Small,
                )
            })
            .ok_or(SyscallError::OutOfMemory)?
    };
    addr_space
        .map_shared_frames_with_cap_ids(
            target,
            &frames,
            Some(&caps),
            prot_to_vma_flags(prot),
            VmaType::Anonymous,
        )
        .map_err(|_| SyscallError::OutOfMemory)?;
    crate::syscall::linux_io_uring::note_mapping(fd, caps);
    if !fixed {
        let _ = task
            .process
            .mmap_hint
            .fetch_max(target.saturating_add(map_len), Ordering::Relaxed);
    }
    Ok(Some(target))
}

/// SYS_MMAP (100): map anonymous virtual memory.
///
/// `MAP_ANONYMOUS` maps fresh anonymous frames. File-backed `MAP_PRIVATE`
/// copies the file into anonymous frames; file-backed `MAP_SHARED` maps the
/// frames exposed by `Scheme::mmap_frames` (display surfaces).
///
/// Returns the mapped virtual address on success, or a negative error code.
pub fn sys_mmap(
    addr: u64,
    len: u64,
    prot: u32,
    flags: u32,
    fd_raw: u64,
    offset: u64,
) -> Result<u64, SyscallError> {
    //  Validate arguments
    if len == 0 {
        return Err(SyscallError::InvalidArgument);
    }

    let known_flags = MAP_SHARED
        | MAP_PRIVATE
        | MAP_FIXED
        | MAP_ANONYMOUS
        | MAP_HUGETLB
        | MAP_FIXED_NOREPLACE
        | MAP_SHARED_HINTS;
    if flags & !known_flags != 0 {
        return Err(SyscallError::InvalidArgument);
    }
    if flags & MAP_FIXED != 0 && flags & MAP_FIXED_NOREPLACE != 0 {
        return Err(SyscallError::InvalidArgument);
    }

    let is_huge = flags & MAP_HUGETLB != 0;
    let page_size = if is_huge {
        crate::memory::address_space::VmaPageSize::Huge
    } else {
        crate::memory::address_space::VmaPageSize::Small
    };
    let page_bytes = page_size.bytes();

    // File-backed mappings: MAP_PRIVATE + fd => copy file data into anonymous pages.
    if flags & MAP_ANONYMOUS == 0 {
        let fd = u32::try_from(fd_raw).map_err(|_| SyscallError::BadHandle)?;
        let file_offset = offset;

        if let Some(target) = map_uring_frames(fd, addr, len, prot, flags, file_offset)? {
            return Ok(target);
        }
        let is_private = flags & MAP_PRIVATE != 0;
        let is_shared = flags & MAP_SHARED != 0;
        if is_private == is_shared {
            return Err(SyscallError::InvalidArgument);
        }
        if is_shared {
            return map_shared_file(fd_raw, addr, len, prot, flags, offset);
        }
        if prot & !(PROT_READ | PROT_WRITE | PROT_EXEC) != 0 {
            return Err(SyscallError::InvalidArgument);
        }

        let len_aligned = if is_huge {
            huge_page_align_up(len)
        } else {
            page_align_up(len)
        }
        .ok_or(SyscallError::InvalidArgument)?;
        let n_pages = page_count(len_aligned, page_bytes)?;

        let task = current_task_clone().ok_or(SyscallError::Fault)?;
        let open_file = { task.process.fd_table.lock().get(fd)? };
        let addr_space = task.process.address_space_arc();

        let fixed = flags & (MAP_FIXED | MAP_FIXED_NOREPLACE) != 0;
        let target = if fixed {
            if addr % page_bytes != 0 || addr == 0 {
                return Err(SyscallError::InvalidArgument);
            }
            if !range_fits_user_space(addr, len_aligned) {
                return Err(SyscallError::InvalidArgument);
            }
            if flags & MAP_FIXED_NOREPLACE != 0 {
                if addr_space.has_mapping_in_range(addr, len_aligned) {
                    return Err(SyscallError::AlreadyExists);
                }
            } else {
                addr_space
                    .unmap_range(addr, len_aligned)
                    .map_err(|_| SyscallError::InvalidArgument)?;
            }
            addr
        } else {
            let hint = if addr != 0 {
                addr
            } else {
                task.process.mmap_hint.load(Ordering::Relaxed)
            };
            addr_space
                .find_free_vma_range(hint, n_pages, page_size)
                .or_else(|| {
                    addr_space.find_free_vma_range(crate::kaslr::mmap_base(), n_pages, page_size)
                })
                .ok_or(SyscallError::OutOfMemory)?
        };

        let vma_flags = prot_to_vma_flags(prot);
        addr_space
            .map_region(target, n_pages, vma_flags, VmaType::Anonymous, page_size)
            .map_err(|_| SyscallError::OutOfMemory)?;

        // Copy file content into the mapped pages via HHDM.
        let read_len = usize::try_from(len).map_err(|_| SyscallError::InvalidArgument)?;
        let mut kbuf = [0u8; 4096];
        let mut file_off = file_offset;
        let mut dst_off = 0usize;
        while dst_off < read_len {
            let chunk = core::cmp::min(4096, read_len - dst_off);
            let n = open_file.pread(file_off, &mut kbuf[..chunk]).unwrap_or(0);
            if n == 0 {
                break;
            }
            let mut written = 0;
            while written < n {
                let vaddr = target + (dst_off + written) as u64;
                let page_off = (vaddr & 0xFFF) as usize;
                let to_write = core::cmp::min(n - written, 4096 - page_off);
                let phys = addr_space
                    .translate(VirtAddr::new(vaddr))
                    .ok_or(SyscallError::Fault)?;
                let hhdm_ptr = crate::memory::phys_to_virt(phys.as_u64()) as *mut u8;
                unsafe {
                    core::ptr::copy_nonoverlapping(kbuf.as_ptr().add(written), hhdm_ptr, to_write);
                }
                written += to_write;
            }
            file_off += n as u64;
            dst_off += n;
        }

        if !fixed {
            let new_hint = target.saturating_add(len_aligned);
            let _ = task
                .process
                .mmap_hint
                .fetch_max(new_hint, Ordering::Relaxed);
        }

        log::trace!(
            "sys_mmap: file-backed {:#x}..{:#x} (fd={}, off={:#x})",
            target,
            target + len_aligned,
            fd,
            file_offset,
        );
        return Ok(target);
    }

    let is_private = flags & MAP_PRIVATE != 0;
    let is_shared = flags & MAP_SHARED != 0;
    // Exactly one of MAP_PRIVATE / MAP_SHARED.
    if is_private == is_shared {
        return Err(SyscallError::InvalidArgument);
    }

    // Anonymous mapping currently requires page-aligned zero offset.
    if offset != 0 {
        return Err(SyscallError::InvalidArgument);
    }

    // Reject unknown PROT bits.
    if prot & !(PROT_READ | PROT_WRITE | PROT_EXEC) != 0 {
        return Err(SyscallError::InvalidArgument);
    }

    // Round len up to a page boundary.  Overflow of len itself is caught here.
    let len_aligned = if is_huge {
        huge_page_align_up(len)
    } else {
        page_align_up(len)
    }
    .ok_or(SyscallError::InvalidArgument)?;
    let n_pages = page_count(len_aligned, page_bytes)?;

    //  Determine the target virtual address
    let task = current_task_clone().ok_or(SyscallError::Fault)?;
    let addr_space = task.process.address_space_arc();

    let fixed = flags & (MAP_FIXED | MAP_FIXED_NOREPLACE) != 0;
    let target = if fixed {
        // MAP_FIXED / MAP_FIXED_NOREPLACE: the caller demands this exact
        // page-aligned address.
        if addr % page_bytes != 0 || addr == 0 {
            return Err(SyscallError::InvalidArgument);
        }
        if !range_fits_user_space(addr, len_aligned) {
            return Err(SyscallError::InvalidArgument);
        }
        if flags & MAP_FIXED_NOREPLACE != 0 {
            // MAP_FIXED_NOREPLACE: fail if any mapping overlaps.
            if addr_space.has_mapping_in_range(addr, len_aligned) {
                return Err(SyscallError::AlreadyExists);
            }
        } else {
            // Linux MAP_FIXED semantics: unmap overlaps before remap.
            addr_space
                .unmap_range(addr, len_aligned)
                .map_err(|_| SyscallError::InvalidArgument)?;
        }
        addr
    } else {
        // Hint-based: use addr as a hint when non-zero, else use mmap_hint.
        let hint = if addr != 0 {
            addr
        } else {
            task.process.mmap_hint.load(Ordering::Relaxed)
        };

        // Try the hint first, then fall back to KASLR-randomized base.
        addr_space
            .find_free_vma_range(hint, n_pages, page_size)
            .or_else(|| {
                addr_space.find_free_vma_range(crate::kaslr::mmap_base(), n_pages, page_size)
            })
            .ok_or(SyscallError::OutOfMemory)?
    };

    //  Map the region (lazily)
    let vma_flags = prot_to_vma_flags(prot);
    addr_space
        .reserve_region(target, n_pages, vma_flags, VmaType::Anonymous, page_size)
        .map_err(|_| SyscallError::OutOfMemory)?;

    //  Advance mmap_hint past the new mapping (non-fixed only)
    if !fixed {
        let new_hint = target.saturating_add(len_aligned);
        // Atomically advance: only update if it moves forward.
        let _ = task
            .process
            .mmap_hint
            .fetch_max(new_hint, Ordering::Relaxed);
    }

    log::trace!(
        "sys_mmap: mapped {:#x}..{:#x} ({} pages, prot={:#x}, flags={:#x})",
        target,
        target + len_aligned,
        n_pages,
        prot,
        flags,
    );

    Ok(target)
}

// ================================================================================
// sys_munmap
// ================================================================================

/// SYS_MUNMAP (101): unmap a virtual memory range.
///
/// `addr` must be page-aligned.  `len` is rounded up to a page boundary.
/// Unmapping an address range that contains no mappings is silently ignored
/// (POSIX behaviour).
pub fn sys_munmap(addr: u64, len: u64) -> Result<u64, SyscallError> {
    if addr == 0 || addr & 0xFFF != 0 {
        return Err(SyscallError::InvalidArgument);
    }
    if len == 0 {
        return Err(SyscallError::InvalidArgument);
    }

    let len_aligned = page_align_up(len).ok_or(SyscallError::InvalidArgument)?;
    if !range_fits_user_space(addr, len_aligned) {
        return Err(SyscallError::InvalidArgument);
    }

    let task = current_task_clone().ok_or(SyscallError::Fault)?;
    task.process
        .address_space_arc()
        .unmap_range(addr, len_aligned)
        .map_err(|_| SyscallError::InvalidArgument)?;

    log::trace!(
        "sys_munmap: unmapped {:#x}..{:#x}",
        addr,
        addr + len_aligned
    );

    Ok(0)
}

/// SYS_MREMAP (103): resize an existing mapping.
///
/// Current support:
/// - Shrink in place.
/// - Grow in place when the following range is free.
/// - If `MREMAP_MAYMOVE` is set and growth in place fails, relocate only when
///   the source mapping is still fully lazy (no present pages yet).
pub fn sys_mremap(
    old_addr: u64,
    old_size: u64,
    new_size: u64,
    flags: u64,
) -> Result<u64, SyscallError> {
    if old_size == 0 || new_size == 0 {
        return Err(SyscallError::InvalidArgument);
    }
    if flags & !MREMAP_MAYMOVE != 0 {
        return Err(SyscallError::InvalidArgument);
    }

    let task = current_task_clone().ok_or(SyscallError::Fault)?;
    let addr_space = task.process.address_space_arc();
    let vma = addr_space
        .region_by_start(old_addr)
        .ok_or(SyscallError::Fault)?;

    let page_bytes = vma.page_size.bytes();
    if old_addr % page_bytes != 0 {
        return Err(SyscallError::InvalidArgument);
    }

    let old_len_aligned = if vma.page_size == crate::memory::address_space::VmaPageSize::Huge {
        huge_page_align_up(old_size)
    } else {
        page_align_up(old_size)
    }
    .ok_or(SyscallError::InvalidArgument)?;
    let new_len_aligned = if vma.page_size == crate::memory::address_space::VmaPageSize::Huge {
        huge_page_align_up(new_size)
    } else {
        page_align_up(new_size)
    }
    .ok_or(SyscallError::InvalidArgument)?;

    let tracked_len = (vma.page_count as u64)
        .checked_mul(page_bytes)
        .ok_or(SyscallError::InvalidArgument)?;
    if old_len_aligned != tracked_len {
        return Err(SyscallError::InvalidArgument);
    }

    if new_len_aligned == old_len_aligned {
        return Ok(old_addr);
    }

    if new_len_aligned < old_len_aligned {
        let tail_addr = old_addr
            .checked_add(new_len_aligned)
            .ok_or(SyscallError::InvalidArgument)?;
        let tail_len = old_len_aligned - new_len_aligned;
        addr_space
            .unmap_range(tail_addr, tail_len)
            .map_err(|_| SyscallError::InvalidArgument)?;
        return Ok(old_addr);
    }

    let grow_len = new_len_aligned - old_len_aligned;
    let grow_start = old_addr
        .checked_add(old_len_aligned)
        .ok_or(SyscallError::InvalidArgument)?;
    if !range_fits_user_space(grow_start, grow_len) {
        return Err(SyscallError::InvalidArgument);
    }

    if !addr_space.has_mapping_in_range(grow_start, grow_len) {
        let grow_pages = page_count(grow_len, page_bytes)?;
        addr_space
            .reserve_region(
                grow_start,
                grow_pages,
                vma.flags,
                vma.vma_type,
                vma.page_size,
            )
            .map_err(|_| SyscallError::OutOfMemory)?;
        return Ok(old_addr);
    }

    if flags & MREMAP_MAYMOVE == 0 {
        return Err(SyscallError::OutOfMemory);
    }

    let has_present_pages = addr_space
        .any_mapped_in_range(old_addr, old_len_aligned, vma.page_size)
        .map_err(|_| SyscallError::InvalidArgument)?;
    if has_present_pages {
        return Err(SyscallError::OutOfMemory);
    }

    let new_pages = page_count(new_len_aligned, page_bytes)?;
    let new_addr = addr_space
        .find_free_vma_range(crate::kaslr::mmap_base(), new_pages, vma.page_size)
        .ok_or(SyscallError::OutOfMemory)?;

    addr_space
        .unmap_range(old_addr, old_len_aligned)
        .map_err(|_| SyscallError::InvalidArgument)?;
    addr_space
        .reserve_region(new_addr, new_pages, vma.flags, vma.vma_type, vma.page_size)
        .map_err(|_| SyscallError::OutOfMemory)?;
    Ok(new_addr)
}

/// SYS_MPROTECT (104): change permissions in an existing mapping range.
pub fn sys_mprotect(addr: u64, len: u64, prot: u64) -> Result<u64, SyscallError> {
    if len == 0 || addr == 0 || addr & 0xFFF != 0 {
        return Err(SyscallError::InvalidArgument);
    }
    let prot_u32 = u32::try_from(prot).map_err(|_| SyscallError::InvalidArgument)?;
    if prot_u32 & !(PROT_READ | PROT_WRITE | PROT_EXEC) != 0 {
        return Err(SyscallError::InvalidArgument);
    }

    let len_aligned = page_align_up(len).ok_or(SyscallError::InvalidArgument)?;
    if !range_fits_user_space(addr, len_aligned) {
        return Err(SyscallError::InvalidArgument);
    }

    let task = current_task_clone().ok_or(SyscallError::Fault)?;
    let addr_space = task.process.address_space_arc();
    let flags = prot_to_vma_flags(prot_u32);

    addr_space
        .protect_range(addr, len_aligned, flags)
        .map_err(|_| SyscallError::InvalidArgument)?;

    Ok(0)
}

/// SYS_MLOCK (108): pin the backing blocks of a mapped range.
///
/// The pin keeps each block alive until `SYS_MUNLOCK`, `munmap`, or process
/// teardown. Locks are per effective mapping and are not inherited by `fork`.
pub fn sys_mlock(addr: u64, len: u64) -> Result<u64, SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::Fault)?;
    task.process
        .address_space_arc()
        .mlock_range(addr, len)
        .map_err(|error| {
            log::debug!("sys_mlock({:#x}, {:#x}) failed: {}", addr, len, error);
            SyscallError::InvalidArgument
        })?;
    Ok(0)
}

/// SYS_MUNLOCK (109): release pins installed by `SYS_MLOCK`.
pub fn sys_munlock(addr: u64, len: u64) -> Result<u64, SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::Fault)?;
    task.process
        .address_space_arc()
        .munlock_range(addr, len)
        .map_err(|error| {
            log::debug!("sys_munlock({:#x}, {:#x}) failed: {}", addr, len, error);
            SyscallError::InvalidArgument
        })?;
    Ok(0)
}

/// SYS_MEM_REGION_EXPORT (105): export a tracked region as a public handle.
pub fn sys_mem_region_export(addr: u64) -> Result<u64, SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::Fault)?;
    let address_space = task.process.address_space_arc();
    let handle_cap = crate::capability::CapId::new();
    let resource_id = crate::memory::memory_region_registry()
        .export_region(&address_space, addr, handle_cap)
        .map_err(|error| match error {
            crate::memory::RegionCapError::InvalidRegion
            | crate::memory::RegionCapError::IncompleteRegion
            | crate::memory::RegionCapError::InvalidAddress => SyscallError::InvalidArgument,
            crate::memory::RegionCapError::PermissionDenied => SyscallError::PermissionDenied,
            crate::memory::RegionCapError::OutOfMemory => SyscallError::OutOfMemory,
            crate::memory::RegionCapError::InconsistentState => SyscallError::IoError,
            crate::memory::RegionCapError::NotFound => SyscallError::NotFound,
        })?;

    let cap = crate::capability::Capability {
        id: handle_cap,
        resource_type: crate::capability::ResourceType::MemoryRegion,
        permissions: crate::capability::CapPermissions {
            read: true,
            write: true,
            execute: true,
            grant: true,
            revoke: true,
        },
        resource: resource_id as usize,
        badge: handle_cap.as_u64(),
        dma: crate::capability::DmaRights::none(),
    };
    let cap_id = unsafe { (&*task.process.capabilities.get()).insert(cap) };
    Ok(cap_id.as_u64())
}

/// SYS_MEM_REGION_MAP (106): map an exported region into the caller.
pub fn sys_mem_region_map(handle: u64, addr_hint: u64, out_ptr: u64) -> Result<u64, SyscallError> {
    crate::silo::enforce_cap_for_current_task(handle)?;
    if out_ptr == 0 {
        return Err(SyscallError::Fault);
    }
    // Validate the output buffer before adding a mapping so EFAULT cannot
    // leave a leaked VMA behind.
    let user = crate::memory::UserSliceWrite::new(out_ptr, core::mem::size_of::<u64>())?;

    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    let caps = unsafe { &*task.process.capabilities.get() };
    let cap = caps
        .get(crate::capability::CapId::from_raw(handle))
        .ok_or(SyscallError::BadHandle)?;
    if cap.resource_type != crate::capability::ResourceType::MemoryRegion {
        return Err(SyscallError::BadHandle);
    }

    let requested_flags = VmaFlags {
        readable: cap.permissions.read,
        writable: cap.permissions.write,
        executable: cap.permissions.execute,
        user_accessible: true,
    };
    let address_space = task.process.address_space_arc();
    let (base, size) = crate::memory::memory_region_registry()
        .map_region(
            cap.resource as u64,
            &address_space,
            addr_hint,
            requested_flags,
        )
        .map_err(|error| match error {
            crate::memory::RegionCapError::NotFound => SyscallError::NotFound,
            crate::memory::RegionCapError::InvalidRegion
            | crate::memory::RegionCapError::IncompleteRegion
            | crate::memory::RegionCapError::InvalidAddress => SyscallError::InvalidArgument,
            crate::memory::RegionCapError::PermissionDenied => SyscallError::PermissionDenied,
            crate::memory::RegionCapError::OutOfMemory => SyscallError::OutOfMemory,
            crate::memory::RegionCapError::InconsistentState => SyscallError::IoError,
        })?;

    let bytes = base.to_ne_bytes();
    if user.copy_from(&bytes) != bytes.len() {
        return Err(SyscallError::Fault);
    }
    Ok(size)
}

/// SYS_MEM_REGION_INFO (107): query metadata about an exported region.
pub fn sys_mem_region_info(handle: u64, out_ptr: u64) -> Result<u64, SyscallError> {
    crate::silo::enforce_cap_for_current_task(handle)?;
    if out_ptr == 0 {
        return Err(SyscallError::Fault);
    }

    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    let caps = unsafe { &*task.process.capabilities.get() };
    let cap = caps
        .get(crate::capability::CapId::from_raw(handle))
        .ok_or(SyscallError::BadHandle)?;
    if cap.resource_type != crate::capability::ResourceType::MemoryRegion {
        return Err(SyscallError::BadHandle);
    }

    let info = crate::memory::memory_region_registry()
        .info(cap.resource as u64)
        .ok_or(SyscallError::NotFound)?;
    let abi = MemoryRegionInfoAbi {
        size: info.size,
        page_size: info.page_size.bytes(),
        flags: vma_flags_to_prot(info.flags),
        _reserved: 0,
    };
    let user =
        crate::memory::UserSliceWrite::new(out_ptr, core::mem::size_of::<MemoryRegionInfoAbi>())?;
    let bytes = unsafe {
        core::slice::from_raw_parts(
            &abi as *const MemoryRegionInfoAbi as *const u8,
            core::mem::size_of::<MemoryRegionInfoAbi>(),
        )
    };
    if user.copy_from(bytes) != bytes.len() {
        return Err(SyscallError::Fault);
    }
    Ok(0)
}

// ================================================================================
// sys_brk
// ================================================================================

/// SYS_BRK (102): set or query the program break (top of heap).
///
/// Calling convention (matches Linux):
///
/// | `addr`          | Behaviour                                              |
/// |-----------------|--------------------------------------------------------|
/// | `0`             | Query : return current break unchanged.                |
/// | `> current_brk` | Extend heap; new pages are zero-filled RW anonymous.   |
/// | `< current_brk` | Shrink heap; backing pages are freed.                  |
/// | `< BRK_BASE`    | Invalid : return current break unchanged (Linux compat).|
///
/// On any error (OOM, out-of-range) the **unchanged** break is returned rather
/// than a negative code : this is the Linux `brk(2)` contract.
pub fn sys_brk(addr: u64) -> Result<u64, SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::Fault)?;

    //  Lazy initialisation ======================================================================================================================================================
    // `task.process.brk == 0` means this task has never called brk.  The heap starts
    // empty at BRK_BASE; no pages are mapped yet.
    let current_brk = {
        let raw = task.process.brk.load(Ordering::Relaxed);
        if raw == 0 {
            task.process.brk.store(BRK_BASE, Ordering::Relaxed);
            BRK_BASE
        } else {
            raw
        }
    };

    //  Query ==============================
    if addr == 0 {
        return Ok(current_brk);
    }

    //  Range checks ==========================================================================================================================================================================
    // Reject attempts to move the break below the heap base or into kernel AS.
    if addr < BRK_BASE || addr >= USER_SPACE_END {
        return Ok(current_brk); // return unchanged (Linux behaviour)
    }

    //  Compute page-aligned extents ========================================================================================================================================================
    // The heap occupies [BRK_BASE, page_align_up(current_brk)).
    // Any bytes in the last partial page are already backed but not accounted
    // for in the page-end calculation : they stay mapped on shrink.
    let old_page_end = page_align_up(current_brk).unwrap_or(current_brk);
    let Some(new_page_end) = page_align_up(addr) else {
        // Aligning near the top of the address space would wrap; refuse the
        // brk change and return the unchanged break (Linux brk contract).
        return Ok(current_brk);
    };

    if new_page_end > old_page_end {
        //  Grow: map [old_page_end, new_page_end) ================================================================================
        let n_pages = page_count(new_page_end - old_page_end, 4096)?;
        let vma_flags = VmaFlags {
            readable: true,
            writable: true,
            executable: false,
            user_accessible: true,
        };
        if task
            .process
            .address_space_arc()
            .reserve_region(
                old_page_end,
                n_pages,
                vma_flags,
                VmaType::Anonymous,
                crate::memory::address_space::VmaPageSize::Small,
            )
            .is_err()
        {
            // OOM : return the unchanged break (Linux behaviour).
            return Ok(current_brk);
        }
        log::trace!(
            "sys_brk: grow {:#x}..{:#x} ({} pages, lazy)",
            old_page_end,
            new_page_end,
            n_pages,
        );
    } else if new_page_end < old_page_end {
        //  Shrink: unmap [new_page_end, old_page_end) ============================================================
        let len = old_page_end - new_page_end;
        if task
            .process
            .address_space_arc()
            .unmap_range(new_page_end, len)
            .is_err()
        {
            return Ok(current_brk);
        }
        log::trace!(
            "sys_brk: shrink {:#x}..{:#x} (-{} pages)",
            new_page_end,
            old_page_end,
            len / 4096,
        );
    }
    // If new_page_end == old_page_end, only the sub-page byte offset changed;
    // no page-table operations are needed.

    //  Commit the new exact-byte program break ==========================================================================================
    task.process.brk.store(addr, Ordering::Relaxed);
    Ok(addr)
}
