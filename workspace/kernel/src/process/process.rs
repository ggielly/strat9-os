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

use crate::{
    capability::CapabilityTable,
    ipc::quota::IpcQuota,
    memory::AddressSpace,
    process::{signal::SigActionData, task::SyncUnsafeCell},
    sync::SpinLock,
    vfs::FileDescriptorTable,
};
use alloc::{string::String, sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8};

/// Syscall ABI personality of a process.
///
/// A process starts in the native Strat9 ABI. It may switch, once, to the
/// Linux x86_64 ABI (`SYS_PROC_SET_ABI`). The Linux personality is inherited
/// across `fork` and preserved by `execve`; it is what lets an ELF binary
/// linked against Linux numbers run unmodified.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProcessAbi {
    /// Strat9 native syscall numbers and wire formats.
    Native = 0,
    /// Linux x86_64 syscall numbers and wire formats.
    Linux = 1,
}

impl ProcessAbi {
    /// Decodes a stored raw value; unknown values fall back to `Native`.
    pub const fn from_raw(raw: u8) -> Self {
        if raw == Self::Linux as u8 {
            Self::Linux
        } else {
            Self::Native
        }
    }

    /// Raw value stored in `Process::abi`.
    pub const fn as_raw(self) -> u8 {
        self as u8
    }

    /// Short name for diagnostics and `/proc`-style reporting.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Native => "strat9",
            Self::Linux => "linux",
        }
    }
}

/// Represents a process (a group of threads sharing resources).
pub struct Process {
    /// Process identifier visible to userspace.
    pub pid: crate::process::Pid,

    /// Syscall ABI personality (see [`ProcessAbi`]).
    pub abi: AtomicU8,

    /// Address space for this process
    pub address_space: SyncUnsafeCell<Arc<AddressSpace>>,
    /// Serializes replacement and cloning of the process address space Arc.
    pub address_space_lock: SpinLock<()>,
    /// File descriptor table for this process.
    ///
    /// Locked: threads of one process share it, and everything (open, close,
    /// dup, fcntl) runs concurrently on several CPUs. Never hold the guard
    /// across scheme I/O or across the `Drop` of an `OpenFile`.
    pub fd_table: SpinLock<FileDescriptorTable>,
    /// Capabilities granted to this process
    pub capabilities: SyncUnsafeCell<CapabilityTable>,

    /// Signal actions (handlers) for this process
    pub signal_actions: SyncUnsafeCell<[SigActionData; 64]>,

    /// Program break (end of heap), in bytes. 0 = not yet initialised.
    pub brk: AtomicU64,
    /// mmap_hint: next candidate virtual address for anonymous mmap allocations
    pub mmap_hint: AtomicU64,

    /// Current working directory path (POSIX, inherited by children).
    /// Used as a cache for `getcwd()` and as the fallback for `AT_FDCWD`
    /// resolution. The authoritative CWD root is `cwd_fd`.
    pub cwd: SpinLock<String>,
    /// File descriptor pointing to the current working directory.
    /// Used by `*at()` syscalls as the resolution root.
    /// `usize::MAX` means "not yet set : fall back to root `/`".
    pub cwd_fd: AtomicU64,
    /// File creation mask (inherited by children, NOT reset by exec).
    pub umask: AtomicU32,

    /// Per-process IPC resource quotas (channels, queue slots, bytes).
    pub ipc_quota: IpcQuota,

    /// IPC ABI v2 generation-tagged handle table.
    pub ipc_v2: SpinLock<crate::ipc::v2::HandleTable>,

    /// Linux ABI socket table (fake socket fd -> slot + backing /net fd).
    pub linux_sockets: SpinLock<crate::process::linux_socket::LinuxSocketTable>,
    /// Linux io_uring fd -> ring instance.
    pub linux_io_urings: SpinLock<crate::process::linux_io_uring::LinuxIoUringTable>,
    /// Linux `PR_SET_NO_NEW_PRIVS` state (required for unprivileged seccomp filters).
    pub no_new_privs: AtomicBool,
    /// Installed classic BPF seccomp filters as raw `sock_filter` byte programs.
    pub seccomp_filters: SpinLock<Vec<Vec<u8>>>,
    /// Legacy `SECCOMP_MODE_STRICT` flag.
    pub seccomp_strict: AtomicBool,
    /// Seccomp user-notification listener attached to the filter stack.
    pub seccomp_listener: SpinLock<Option<Arc<crate::process::seccomp_notify::SeccompListener>>>,
    /// Open listener fd numbers mapped to their listener instance.
    pub seccomp_listener_fds:
        SpinLock<Vec<(u32, Arc<crate::process::seccomp_notify::SeccompListener>)>>,
}

impl Process {
    /// Creates a new instance.
    pub fn new(pid: crate::process::Pid, address_space: Arc<AddressSpace>) -> Self {
        address_space.set_owner_pid(pid);
        Self {
            pid,
            abi: AtomicU8::new(ProcessAbi::Native.as_raw()),
            address_space: SyncUnsafeCell::new(address_space),
            address_space_lock: SpinLock::new(()),
            fd_table: SpinLock::new(FileDescriptorTable::new()),
            capabilities: SyncUnsafeCell::new(CapabilityTable::new()),
            signal_actions: SyncUnsafeCell::new([SigActionData::default(); 64]),
            brk: AtomicU64::new(0),
            mmap_hint: AtomicU64::new(crate::kaslr::mmap_base()),
            cwd: SpinLock::new(String::from("/")),
            cwd_fd: AtomicU64::new(u64::MAX),
            umask: AtomicU32::new(0o022),
            ipc_quota: IpcQuota::new(),
            ipc_v2: SpinLock::new(crate::ipc::v2::HandleTable::new()),
            linux_sockets: SpinLock::new(crate::process::linux_socket::LinuxSocketTable::new()),
            linux_io_urings: SpinLock::new(crate::process::linux_io_uring::LinuxIoUringTable::new()),
            no_new_privs: AtomicBool::new(false),
            seccomp_filters: SpinLock::new(Vec::new()),
            seccomp_strict: AtomicBool::new(false),
            seccomp_listener: SpinLock::new(None),
            seccomp_listener_fds: SpinLock::new(Vec::new()),
        }
    }

    /// Current syscall ABI personality.
    pub fn abi(&self) -> ProcessAbi {
        ProcessAbi::from_raw(self.abi.load(core::sync::atomic::Ordering::Relaxed))
    }

    /// Switch the process to a syscall ABI personality.
    pub fn set_abi(&self, abi: ProcessAbi) {
        self.abi
            .store(abi.as_raw(), core::sync::atomic::Ordering::Relaxed);
    }

    /// True when the process uses the Linux syscall personality.
    pub fn is_linux_abi(&self) -> bool {
        self.abi() == ProcessAbi::Linux
    }

    /// Clone the current address-space Arc under the process slot lock.
    pub fn address_space_arc(&self) -> Arc<AddressSpace> {
        let _guard = self.address_space_lock.lock();
        unsafe { (&*self.address_space.get()).clone() }
    }

    /// Replace the current address-space Arc and return the previous value.
    pub fn replace_address_space(&self, new_address_space: Arc<AddressSpace>) -> Arc<AddressSpace> {
        let _guard = self.address_space_lock.lock();
        unsafe { core::mem::replace(&mut *self.address_space.get(), new_address_space) }
    }
}
