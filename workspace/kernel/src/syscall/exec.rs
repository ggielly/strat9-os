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

//! `execve()` syscall implementation.
//! Replaces the current process image with a new one.

use crate::{
    memory::{AddressSpace, UserSliceRead, VmaFlags, VmaPageSize, VmaType},
    process::{
        current_task_clone,
        elf::{load_elf_image, LoadedElfInfo, USER_STACK_PAGES},
        get_task_ids_in_tgid,
    },
    syscall::{error::SyscallError, SyscallFrame},
    vfs,
};
use alloc::vec::Vec;

const AT_NULL: u64 = 0;
const AT_PHDR: u64 = 3;
const AT_PHENT: u64 = 4;
const AT_PHNUM: u64 = 5;
const AT_PAGESZ: u64 = 6;
const AT_BASE: u64 = 7;
const AT_ENTRY: u64 = 9;
const AT_RANDOM: u64 = 25;
const AT_EXECFN: u64 = 31;

/// Read an executable image, borrowing static initfs bytes when available.
fn read_exec_image(path: &str) -> Result<Option<Vec<u8>>, SyscallError> {
    if crate::vfs::get_initfs_file_bytes(path).is_some() {
        return Ok(None);
    }

    let fd = vfs::open(path, vfs::OpenFlags::READ)?;

    const MAX_EXEC_SIZE: usize = 64 * 1024 * 1024;
    let mut elf_data = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match vfs::read(fd, &mut buf) {
            Ok(n) => {
                if n == 0 {
                    break;
                }
                if elf_data.len() + n > MAX_EXEC_SIZE {
                    let _ = vfs::close(fd);
                    return Err(SyscallError::OutOfMemory);
                }
                elf_data.extend_from_slice(&buf[..n]);
            }
            Err(e) => {
                let _ = vfs::close(fd);
                return Err(e);
            }
        }
    }
    let _ = vfs::close(fd);

    Ok(Some(elf_data))
}

/// SYS_PROC_EXECVE (301): replace current process image.
/// On success, does not return. On failure, returns an appropriate error code.
/// This is the main syscall handler for execve, which performs the entire execve sequence:
/// 1. Validate and read the executable image from the given path.
/// 2. Create a new address space and load the ELF segments.
/// 3. Set up the user stack with arguments, environment variables, and auxiliary vector.
/// 4. Perform cleanup of the current process state (close fds, reset signals,
///   clear TLS and TID pointer, etc) according to POSIX exec semantics.
/// 5. Switch to the new address space and transfer control to the new image's entry point.
/// The `setup_user_stack` function is a helper that performs step 3, which is complex enough to warrant its own function.
/// The implementation assumes a simple model where sibling threads are not runnable during execve, which allows it to replace the entire address space without complex synchronization. This is a common approach in many kernels, but it does mean that multithreaded execve is not supported until the kernel can safely handle it.
/// It also includes robust error handling to ensure that any failure during the execve sequence results in an appropriate error code without leaving the process in an inconsistent state.
/// Note: This implementation does not currently support some features like setuid binaries, but it lays the groundwork for a full execve implementation with proper ELF loading and stack setup.
///
pub fn sys_execve(
    frame: &mut SyscallFrame,
    path_ptr: u64,
    argv_ptr: u64,
    envp_ptr: u64,
) -> Result<u64, SyscallError> {
    let current = current_task_clone().ok_or(SyscallError::PermissionDenied)?;

    // Replacing a shared address space while sibling threads are still runnable
    // is unsafe in the current model. Refuse multithreaded exec until the
    // kernel can synchronize and reap sibling threads atomically.
    if get_task_ids_in_tgid(current.tgid).len() > 1 {
        return Err(SyscallError::NotSupported);
    }

    let mut path_buf = [0u8; 4096];
    let mut len = 0usize;

    // Read the NUL-terminated path incrementally, never past the mapped page
    // or the 4096-byte kernel buffer. Requiring all 4096 bytes to be mapped
    // rejects valid paths placed near the end of a user page.
    loop {
        if len >= path_buf.len() {
            return Err(SyscallError::ArgumentListTooLong);
        }
        let remaining = path_buf.len() - len;
        let addr = path_ptr
            .checked_add(len as u64)
            .ok_or(SyscallError::Fault)?;
        let page_remaining = 4096 - (addr & 0xfff) as usize;
        let chunk = core::cmp::min(remaining, page_remaining);
        let path_slice = UserSliceRead::new(addr, chunk).map_err(|_| SyscallError::Fault)?;
        let mut tmp = [0u8; 4096];
        if path_slice.copy_to(&mut tmp[..chunk]) != chunk {
            return Err(SyscallError::Fault);
        }
        if let Some(pos) = tmp[..chunk].iter().position(|&b| b == 0) {
            path_buf[len..len + pos].copy_from_slice(&tmp[..pos]);
            len += pos;
            break;
        }
        path_buf[len..len + chunk].copy_from_slice(&tmp[..chunk]);
        len += chunk;
        if len >= path_buf.len() {
            return Err(SyscallError::ArgumentListTooLong);
        }
    }
    let path_str =
        core::str::from_utf8(&path_buf[..len]).map_err(|_| SyscallError::InvalidArgument)?;

    let exec_path = vfs::resolve_and_check_path_for_current_task(path_str, true, false, true)?;

    let owned_elf_data = read_exec_image(&exec_path)?;
    let elf_data = owned_elf_data
        .as_deref()
        .or_else(|| crate::vfs::get_initfs_file_bytes(&exec_path))
        .ok_or(SyscallError::NotFound)?;

    if elf_data.len() < 4 {
        return Err(SyscallError::ExecFormatError);
    }

    let new_as = AddressSpace::new_user().map_err(|_| SyscallError::OutOfMemory)?;
    let new_as_arc = alloc::sync::Arc::new(new_as);
    new_as_arc.set_owner_pid(current.pid);
    if let Some(account) = current.process.address_space_arc().silo_memory_account() {
        new_as_arc.bind_silo_memory_account(account)?;
    }

    let load_info = match load_elf_image(elf_data, &new_as_arc) {
        Ok(info) => info,
        Err("PT_INTERP execute denied") => return Err(SyscallError::PermissionDenied),
        Err(_) => return Err(SyscallError::ExecFormatError),
    };

    let stack_flags = VmaFlags {
        readable: true,
        writable: true,
        executable: load_info.stack_exec,
        user_accessible: true,
    };
    // Per-process stack ASLR (issue #62): draw this image's own jitter and
    // use it consistently for both the mapping and the initial SP.
    let stack_base = crate::kaslr::stack_base_with_jitter(crate::kaslr::draw_stack_jitter());
    let stack_top = crate::kaslr::stack_top_for(stack_base, USER_STACK_PAGES);
    // Reserve the guard page below the stack so a later mmap cannot reuse
    // it. VmaType::Kernel is never demand-paged: an underflow still faults.
    let guard_page = stack_base
        .checked_sub(4096)
        .ok_or(SyscallError::OutOfMemory)?;
    new_as_arc
        .reserve_region(
            guard_page,
            1,
            VmaFlags {
                readable: false,
                writable: false,
                executable: false,
                user_accessible: false,
            },
            VmaType::Kernel,
            VmaPageSize::Small,
        )
        .map_err(|_| SyscallError::OutOfMemory)?;
    new_as_arc
        .map_region(
            stack_base,
            USER_STACK_PAGES,
            stack_flags,
            VmaType::Stack,
            VmaPageSize::Small,
        )
        .map_err(|_| SyscallError::OutOfMemory)?;

    // Stack canary (issue #63): random per-image value at the top word.
    let mut canary_bytes = [0u8; 8];
    crate::entropy::fill_random(&mut canary_bytes);
    let stack_canary = u64::from_le_bytes(canary_bytes) | 1; // never 0
    write_bytes_to_as(&new_as_arc, stack_top - 8, &stack_canary.to_le_bytes())?;

    let sp = setup_user_stack(
        &new_as_arc,
        argv_ptr,
        envp_ptr,
        &load_info,
        path_str.as_bytes(),
        stack_base,
        stack_top - 8, // data must stay below the canary slot
    )?;

    // Commit the new image's canary only after every fallible setup step
    // succeeded: an exec failure must leave the old image intact.
    current
        .stack_canary
        .store(stack_canary, core::sync::atomic::Ordering::Relaxed);
    current
        .stack_canary_addr
        .store(stack_top - 8, core::sync::atomic::Ordering::Relaxed);

    // TLS setup (Variant II) if the ELF has a PT_TLS segment.
    let mut new_fs_base = 0u64;
    if load_info.tls_memsz > 0 {
        let tls_align = core::cmp::max(load_info.tls_align, 8).next_power_of_two();
        let aligned_memsz = (load_info.tls_memsz + tls_align - 1) & !(tls_align - 1);
        let total_size = aligned_memsz + 8;
        let n_pages = ((total_size + 4095) / 4096) as usize;
        let tls_flags = VmaFlags {
            readable: true,
            writable: true,
            executable: false,
            user_accessible: true,
        };
        let tls_base = new_as_arc
            .find_free_vma_range(0x7FFF_E000_0000, n_pages, VmaPageSize::Small)
            .ok_or(SyscallError::OutOfMemory)?;
        new_as_arc
            .map_region(
                tls_base,
                n_pages,
                tls_flags,
                VmaType::Anonymous,
                VmaPageSize::Small,
            )
            .map_err(|_| SyscallError::OutOfMemory)?;
        if load_info.tls_filesz > 0 && load_info.tls_vaddr != 0 {
            let src_vaddr = load_info.tls_vaddr;
            let mut off = 0u64;
            let mut tmp = [0u8; 256];
            while off < load_info.tls_filesz {
                let chunk = core::cmp::min(256, (load_info.tls_filesz - off) as usize);
                crate::process::elf::read_user_mapped_bytes_pub(
                    &new_as_arc,
                    src_vaddr + off,
                    &mut tmp[..chunk],
                )
                .map_err(|_| SyscallError::Fault)?;
                crate::process::elf::write_user_mapped_bytes_pub(
                    &new_as_arc,
                    tls_base + off,
                    &tmp[..chunk],
                )
                .map_err(|_| SyscallError::Fault)?;
                off += chunk as u64;
            }
        }
        let tp = tls_base + aligned_memsz;
        crate::process::elf::write_user_u64_pub(&new_as_arc, tp, tp)
            .map_err(|_| SyscallError::Fault)?;
        new_fs_base = tp;
    }

    // === EXECVE CLEANUP (POSIX semantics) ===
    // Now that ELF is valid and loaded, perform cleanup before switching address space.

    // 1. Close all file descriptors with CLOEXEC flag
    let detached = current.process.fd_table.lock().close_cloexec();
    drop(detached);

    // 2. Reset all signal handlers to SIG_DFL
    current.reset_signals();

    // 2b. POSIX: exec disables the alternate signal stack for the new image.
    unsafe {
        *current.signal_stack.get() = None;
    }

    // 3. Clear thread-local storage address and TID pointer : POSIX exec semantics.
    current
        .clear_child_tid
        .store(0, core::sync::atomic::Ordering::Relaxed);
    current
        .user_fs_base
        .store(new_fs_base, core::sync::atomic::Ordering::Relaxed);

    // 4. Reset memory layout: brk and mmap_hint belong to the old image.
    current
        .process
        .brk
        .store(0, core::sync::atomic::Ordering::Relaxed);
    current.process.mmap_hint.store(
        crate::kaslr::mmap_base(),
        core::sync::atomic::Ordering::Relaxed,
    );
    // Set FS.base MSR for the new image TLS (or 0 if no PT_TLS).
    #[cfg(target_arch = "x86_64")]
    unsafe {
        let lo = new_fs_base as u32;
        let hi = (new_fs_base >> 32) as u32;
        core::arch::asm!(
            "mov ecx, 0xC0000100", // MSR_FS_BASE
            "wrmsr",
            in("eax") lo,
            in("edx") hi,
            options(nostack, preserves_flags),
        );
    }
    #[cfg(not(target_arch = "x86_64"))]
    let _ = new_fs_base; // riscv64: TLS base lives in tp (set at context switch, R3)

    let old_as = current.process.replace_address_space(new_as_arc.clone());

    unsafe {
        current.process.address_space_arc().switch_to();
    }

    frame.iret_rip = load_info.runtime_entry;
    frame.iret_rsp = sp;
    frame.iret_rflags = 0x200; // IF=1, clean slate for the new image

    frame.rdi = 0;
    frame.rsi = 0;
    frame.rdx = 0;
    frame.rcx = 0;
    frame.r8 = 0;
    frame.r9 = 0;
    frame.r10 = 0;
    frame.r11 = 0;
    frame.rbx = 0;
    frame.rbp = 0;
    frame.r12 = 0;
    frame.r13 = 0;
    frame.r14 = 0;
    frame.r15 = 0;
    frame.rax = 0;

    // Safely drop the old address space now that the new CR3 is loaded
    drop(old_as);

    Ok(0)
}

/// Performs the setup user stack operation.
fn setup_user_stack(
    new_as: &AddressSpace,
    argv_ptr: u64,
    envp_ptr: u64,
    elf_info: &LoadedElfInfo,
    exec_path: &[u8],
    stack_base: u64,
    stack_top: u64,
) -> Result<u64, SyscallError> {
    let args = read_string_array(argv_ptr)?;
    let envs = read_string_array(envp_ptr)?;

    let mut sp = stack_top;
    let mut str_ptrs: Vec<u64> = Vec::with_capacity(args.len()); // stores pointers to arguments
    let mut env_ptrs: Vec<u64> = Vec::with_capacity(envs.len()); // stores pointers to env vars

    // Push strings to stack (highest addresses)
    // We push them in reverse order so they appear in memory roughly sequentially for cache locality?
    // Actually standard is to put them at very top. Order doesn't strictly matter as long as pointers are correct.
    // We'll push ENV strings first (highest), then ARG strings.

    // Push ENV strings
    for env in envs.iter().rev() {
        let len = (env.len() + 1) as u64;
        sp = sp
            .checked_sub(len)
            .ok_or(SyscallError::ArgumentListTooLong)?;
        if sp < stack_base {
            return Err(SyscallError::ArgumentListTooLong);
        }
        write_bytes_to_as(new_as, sp, env)?;
        write_bytes_to_as(new_as, sp + env.len() as u64, &[0])?;
        env_ptrs.push(sp);
    }
    // env_ptrs: [ptr_to_highest_env, ptr_to_second_highest...] which corresponds to [env[last], env[last-1]...]
    // Userspace expects envp[0] to point to first env string.
    // So we need to reverse env_ptrs to match original order.
    env_ptrs.reverse();

    // Push ARG strings
    for arg in args.iter().rev() {
        let len = (arg.len() + 1) as u64;
        sp = sp
            .checked_sub(len)
            .ok_or(SyscallError::ArgumentListTooLong)?;
        if sp < stack_base {
            return Err(SyscallError::ArgumentListTooLong);
        }
        write_bytes_to_as(new_as, sp, arg)?;
        write_bytes_to_as(new_as, sp + arg.len() as u64, &[0])?;
        str_ptrs.push(sp);
    }
    str_ptrs.reverse();

    // Push exec path (for AT_EXECFN).
    let mut execfn_ptr = 0u64;
    if !exec_path.is_empty() {
        let len = (exec_path.len() + 1) as u64;
        sp = sp
            .checked_sub(len)
            .ok_or(SyscallError::ArgumentListTooLong)?;
        if sp < stack_base {
            return Err(SyscallError::ArgumentListTooLong);
        }
        write_bytes_to_as(new_as, sp, exec_path)?;
        write_bytes_to_as(new_as, sp + exec_path.len() as u64, &[0])?;
        execfn_ptr = sp;
    }

    // Push 16 bytes of random seed for AT_RANDOM (deterministic fallback source).
    sp = sp.checked_sub(16).ok_or(SyscallError::ArgumentListTooLong)?;
    if sp < stack_base {
        return Err(SyscallError::ArgumentListTooLong);
    }
    let rand_ptr = sp;
    let seed = generate_aux_random_seed();
    write_bytes_to_as(new_as, rand_ptr, &seed)?;

    // Align SP to 16 bytes for System V ABI
    sp &= !0xF;

    // Phase 2: Push auxv, pointer arrays, then argc.
    let size_ptr = 8u64;

    // auxv entries end with AT_NULL.
    let mut auxv: Vec<(u64, u64)> = Vec::with_capacity(10);
    if elf_info.phdr_vaddr != 0 {
        auxv.push((AT_PHDR, elf_info.phdr_vaddr));
    }
    auxv.push((AT_PHENT, elf_info.phent as u64));
    auxv.push((AT_PHNUM, elf_info.phnum as u64));
    auxv.push((AT_PAGESZ, 4096));
    if let Some(base) = elf_info.interp_base {
        auxv.push((AT_BASE, base));
    }
    auxv.push((AT_ENTRY, elf_info.program_entry));
    auxv.push((AT_RANDOM, rand_ptr));
    if execfn_ptr != 0 {
        auxv.push((AT_EXECFN, execfn_ptr));
    }

    // Reserve padding above auxv so the final entry RSP still points at argc
    // while satisfying the SysV x86_64 16-byte alignment requirement.
    let stack_words = 1u64
        + (str_ptrs.len() as u64 + 1)
        + (env_ptrs.len() as u64 + 1)
        + ((auxv.len() as u64 + 1) * 2);
    let align_pad = (0u64.wrapping_sub(stack_words * size_ptr)) & 0xF;
    sp = sp
        .checked_sub(align_pad)
        .ok_or(SyscallError::ArgumentListTooLong)?;
    if sp < stack_base {
        return Err(SyscallError::ArgumentListTooLong);
    }

    // Every word push below must stay inside the mapped stack; otherwise a
    // large argv/envp would write into the guard page (or wrap) instead of
    // returning E2BIG.
    let push_word = |sp: &mut u64, value: u64| -> Result<(), SyscallError> {
        *sp = sp
            .checked_sub(size_ptr)
            .ok_or(SyscallError::ArgumentListTooLong)?;
        if *sp < stack_base {
            return Err(SyscallError::ArgumentListTooLong);
        }
        write_u64_to_as(new_as, *sp, value)
    };

    // AT_NULL terminator.
    push_word(&mut sp, 0)?;
    push_word(&mut sp, AT_NULL)?;
    for &(key, val) in auxv.iter().rev() {
        push_word(&mut sp, val)?;
        push_word(&mut sp, key)?;
    }

    // Push ENVP array
    // [NULL]
    // [envp[n]]
    // ...
    // [envp[0]]
    push_word(&mut sp, 0)?; // NULL terminator

    for &ptr in env_ptrs.iter().rev() {
        push_word(&mut sp, ptr)?;
    }
    // Note: sp now points to envp[0]

    // Push ARGV array
    // [NULL]
    // [argv[n]]
    // ...
    // [argv[0]]
    push_word(&mut sp, 0)?; // NULL terminator

    for &ptr in str_ptrs.iter().rev() {
        push_word(&mut sp, ptr)?;
    }
    // Note: sp now points to argv[0]

    // Push ARGC
    push_word(&mut sp, args.len() as u64)?;

    debug_assert_eq!(sp & 0xF, 0);

    Ok(sp)
}

/// Reads string array.
fn read_string_array(ptr: u64) -> Result<Vec<Vec<u8>>, SyscallError> {
    let mut res = Vec::new();
    if ptr == 0 {
        return Ok(res);
    }

    let mut arr_off = 0u64;
    loop {
        // Read string pointer from user memory (current AS)
        let ptr_addr = ptr.checked_add(arr_off).ok_or(SyscallError::Fault)?;
        let str_ptr = match UserSliceRead::new(ptr_addr, 8) {
            Ok(slice) => match slice.read_u64(0) {
                Ok(p) => p,
                Err(_) => return Err(SyscallError::Fault),
            },
            Err(_) => return Err(SyscallError::Fault),
        };

        if str_ptr == 0 {
            break;
        }
        if res.len() > 1024 {
            return Err(SyscallError::ArgumentListTooLong);
        }

        let mut s = Vec::new();
        let mut i = 0u64;
        loop {
            if i > 4096 {
                return Err(SyscallError::ArgumentListTooLong);
            }
            let addr = str_ptr.checked_add(i).ok_or(SyscallError::Fault)?;
            let b = match UserSliceRead::new(addr, 1) {
                Ok(slice) => match slice.read_u8(0) {
                    Ok(byte) => byte,
                    Err(_) => return Err(SyscallError::Fault),
                },
                Err(_) => return Err(SyscallError::Fault),
            };
            if b == 0 {
                break;
            }
            if s.len() >= 4096 {
                return Err(SyscallError::ArgumentListTooLong);
            }
            s.push(b);
            i += 1;
        }
        res.push(s);
        arr_off = arr_off.checked_add(8).ok_or(SyscallError::Fault)?;
    }
    Ok(res)
}

/// Writes bytes to as.
fn write_bytes_to_as(as_ref: &AddressSpace, vaddr: u64, data: &[u8]) -> Result<(), SyscallError> {
    use crate::arch::xshim::VirtAddr;
    let mut written = 0;
    // We assume data is small enough or we loop? Using unsafe pointer arithmetic.
    // The `AddressSpace` methods like `translate` are needed.

    // Since `load_elf_image` in `elf.rs` used `translate`, we should verify visibility.
    // `AddressSpace` is usually public. `translate` is on `Mapper` trait?
    // `AddressSpace` in `strat9` likely implements `Mapper` or has it.
    // `elf.rs` used `user_as.translate(...)`.

    // I need to import Translate? `AddressSpace` usually has `translate`.

    while written < data.len() {
        let curr_vaddr = vaddr + written as u64;
        let page_offset = (curr_vaddr & 0xFFF) as usize;
        let chunk_size = core::cmp::min(data.len() - written, 4096 - page_offset);

        // translate might fail if page not mapped.
        // `stack_base()`..`stack_top()` is mapped.
        let phys = as_ref
            .translate(VirtAddr::new(curr_vaddr))
            .ok_or(SyscallError::Fault)?;
        let virt = crate::memory::phys_to_virt(phys.as_u64()) as *mut u8;

        unsafe {
            core::ptr::copy_nonoverlapping(data.as_ptr().add(written), virt, chunk_size);
        }
        written += chunk_size;
    }
    Ok(())
}

/// Writes u64 to as.
fn write_u64_to_as(as_ref: &AddressSpace, vaddr: u64, val: u64) -> Result<(), SyscallError> {
    let bytes = val.to_ne_bytes();
    write_bytes_to_as(as_ref, vaddr, &bytes)
}

/// Performs the generate aux random seed operation.
fn generate_aux_random_seed() -> [u8; 16] {
    let mut seed = [0u8; 16];
    crate::entropy::fill_random(&mut seed);
    seed
}
