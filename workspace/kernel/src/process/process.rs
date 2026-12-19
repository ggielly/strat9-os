use crate::{
    capability::{CapId, CapPermissions, Capability, CapabilityTable},
    ipc::quota::IpcQuota,
    memory::AddressSpace,
    process::{signal::SigActionData, task::SyncUnsafeCell},
    sync::SpinLock,
    vfs::FileDescriptorTable,
};
use alloc::{string::String, sync::Arc};
use core::sync::atomic::{AtomicU32, AtomicU64};

/// Represents a process (a group of threads sharing resources).
pub struct Process {
    /// Process identifier visible to userspace.
    pub pid: crate::process::Pid,

    /// Address space for this process
    pub address_space: SyncUnsafeCell<Arc<AddressSpace>>,
    /// Serializes replacement and cloning of the process address space Arc.
    pub address_space_lock: SpinLock<()>,
    /// File descriptor table for this process
    pub fd_table: SyncUnsafeCell<FileDescriptorTable>,
    /// Capabilities granted to this process.
    ///
    /// # Locking model
    ///
    /// The table is protected by this per-process spinlock: threads of the
    /// same process may run syscalls concurrently on several CPUs, so every
    /// access must go through this lock or the owned-copy helpers
    /// [`Process::capability`] / [`Process::capability_with_permissions`].
    ///
    /// Rules:
    /// - Never hold the guard across a blocking operation (IPC send/recv,
    ///   waitqueues) or across a call that takes another lock: clone the
    ///   [`Capability`] out first and drop the guard.
    /// - Never hold two processes' capability locks at once. Transfer paths
    ///   duplicate in the source table, drop the guard, then insert in the
    ///   destination table.
    /// - When the guard is held, the only locks that may be taken beneath it
    ///   are the leaf locks reached by `CapabilityTable` itself
    ///   (`CAPABILITY_MANAGER` and the memory-region registry on insert).
    ///   `SILO_MANAGER`, the scheduler and the fd table must be acquired
    ///   before this lock, never after.
    pub capabilities: SpinLock<CapabilityTable>,

    /// Signal actions (handlers) for this process
    pub signal_actions: SyncUnsafeCell<[SigActionData; 64]>,

    /// Program break (end of heap), in bytes. 0 = not yet initialised.
    pub brk: AtomicU64,
    /// mmap_hint: next candidate virtual address for anonymous mmap allocations
    pub mmap_hint: AtomicU64,

    /// Current working directory path (POSIX, inherited by children).
    /// Used as a cache for `getcwd()` and as the fallback for `AT_FDCWD`
    /// resolution. The authoritative CWD root is `cwd_fd`.
    pub cwd: SyncUnsafeCell<String>,
    /// File descriptor pointing to the current working directory.
    /// Used by `*at()` syscalls as the resolution root.
    /// `usize::MAX` means "not yet set : fall back to root `/`".
    pub cwd_fd: AtomicU64,
    /// File creation mask (inherited by children, NOT reset by exec).
    pub umask: AtomicU32,

    /// Per-process IPC resource quotas (channels, queue slots, bytes).
    pub ipc_quota: IpcQuota,
}

impl Process {
    /// Creates a new instance.
    pub fn new(pid: crate::process::Pid, address_space: Arc<AddressSpace>) -> Self {
        address_space.set_owner_pid(pid);
        Self {
            pid,
            address_space: SyncUnsafeCell::new(address_space),
            address_space_lock: SpinLock::new(()),
            fd_table: SyncUnsafeCell::new(FileDescriptorTable::new()),
            capabilities: SpinLock::new(CapabilityTable::new()),
            signal_actions: SyncUnsafeCell::new([SigActionData::default(); 64]),
            brk: AtomicU64::new(0),
            mmap_hint: AtomicU64::new(crate::kaslr::mmap_base()),
            cwd: SyncUnsafeCell::new(String::from("/")),
            cwd_fd: AtomicU64::new(u64::MAX),
            umask: AtomicU32::new(0o022),
            ipc_quota: IpcQuota::new(),
        }
    }

    /// Look up a capability by handle and return an owned copy.
    ///
    /// The per-process capability lock is released before returning, so the
    /// caller may safely perform blocking or lock-taking work with the result.
    pub fn capability(&self, id: CapId) -> Option<Capability> {
        self.capabilities.lock().get(id).cloned()
    }

    /// Look up a capability by handle with a permission check, returning an
    /// owned copy (the lock is released before returning).
    pub fn capability_with_permissions(
        &self,
        id: CapId,
        required: CapPermissions,
    ) -> Option<Capability> {
        self.capabilities
            .lock()
            .get_with_permissions(id, required)
            .cloned()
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
