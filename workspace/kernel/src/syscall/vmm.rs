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

//! s9vm : handlers for the `SYS_VMM_*` syscalls (ABI block 560–593).
//!
//! P0 scope: management of the world registry (`CREATE`, `DESTROY`,
//! `INFO`) and the execution surface driven by the injected exits. The
//! appended calls enumerate worlds/vCPUs, load images/modules/disks, configure
//! CPU/IOMMU/device state, and publish the guest boot hand-off.
//! The calls that depend on guest execution (`MAP_MEM`, `SET_REGS`, `RUN`,
//! `INJECT_IRQ`, `EXIT_HANDLER`, `IRQ_WAIT`) are implemented by the vCPU
//! layer; their ABI is frozen.
//!
//! Access control: `CREATE` requires silo administration; the other calls
//! take a **capability handle** returned by `CREATE`
//! (`ResourceType::Vmm`) or `CREATE_VCPU` (`ResourceType::Vcpu`). The handle
//! is opaque to user space; internal identifiers are never accepted
//! directly.

use super::error::SyscallError;
use crate::{
    capability::{get_capability_manager, CapId, CapPermissions, ResourceType},
    memory::{UserSliceRead, UserSliceWrite},
    process::current_task_clone,
    s9vm,
    s9vm::{
        cpuid::{self, CpuidPolicy},
        iommu::IommuError,
        memmap::MapError,
        vm::{self, VmError},
    },
    silo,
    sync::{FixedQueue, SpinLock},
};
use alloc::{vec, vec::Vec};
use strat9_abi::vmm::{
    iommu_flags, iommu_passthrough_flags, migration_ctl, state, vcpu_flags, VmmApicvInfo,
    VmmCpuidPolicy, VmmImageInfo, VmmInfo, VmmIommuMap, VmmIommuPassthrough, VmmMigrationCtl,
    VmmRegs, VmmVcpuInfo, VmmWorldEntry, VmmWorldStats, VMM_ABI_VERSION, VMM_CMDLINE_MAX,
    VMM_DISK_MAX_BYTES, VMM_DISK_SECTOR_SIZE, VMM_IOMMU_MAX_MAP_BYTES, VMM_LIST_MAX,
    VMM_MIGRATION_MAX_CHUNK, VMM_MODULE_MAX_BYTES, VMM_NAME_MAX, VMM_SNAPSHOT_FORMAT_VERSION,
    VMM_SNAPSHOT_MAX_BYTES, VMM_VCPU_LIST_MAX, VmmDisplayInfo, VmmDisplayInputEvent,
    VmmDisplayReadRequest, VmmLinuxInfo, VmmLinuxRequest, VMM_DISPLAY_ABI_VERSION,
    VMM_DISPLAY_MAX_READ, VMM_LINUX_ABI_VERSION, VMM_LINUX_CMDLINE_MAX, VMM_LINUX_IMAGE_MAX,
    VMM_LINUX_INITRD_MAX,
};

/// Maximum size of a structure read from user space.
const MAX_STRUCT: usize = 192;

/// Maximum size of a guest image accepted by `SYS_VMM_LOAD_IMAGE`.
///
/// The bytes are copied into a temporary kernel buffer before the loader parses
/// them, so this bound also protects kernel memory.
const MAX_IMAGE_BYTES: u64 = 16 * 1024 * 1024;

/// Budget for each world/vCPU teardown wait. The syscall ABI has no timeout
/// argument, so this is the single tunable policy value.
pub const DESTROY_TIMEOUT_NS: u64 = 1_000_000_000;

const _: () = assert!(VMM_MODULE_MAX_BYTES <= crate::memory::userslice::MAX_USER_SLICE_LEN);
const _: () =
    assert!(VMM_SNAPSHOT_MAX_BYTES <= crate::memory::userslice::MAX_USER_SLICE_LEN as u64);
const _: () = assert!(
    VMM_SNAPSHOT_FORMAT_VERSION == crate::s9vm::snapshot::VERSION
);
const _: () = assert!(
    crate::s9vm::snapshot::MAX_VCPUS == vm::MAX_VCPUS_PER_WORLD
);

/// Serializes capability publication with world/vCPU destruction.
///
/// This remains a spinlock internally; acquire it with
/// [`crate::sync::lock_mutex`] so contention sleeps. The guard intentionally
/// remains held across bounded teardown waits. Lock order is
/// `VMM_LIFECYCLE -> IOMMU_OP_LOCK`; never acquire in reverse.
static VMM_LIFECYCLE: spin::Mutex<()> = spin::Mutex::new(());

#[derive(Clone, Copy, Debug)]
enum PendingDestroy {
    World(u64),
    Vcpu(u64),
    Migration(u64),
}

// More than the maximum number of world + vCPU objects. The queue is fixed-size
// because last-reference capability release can run under the scheduler lock.
const PENDING_DESTROY_CAPACITY: usize = 4096;
static PENDING_DESTROYS: SpinLock<FixedQueue<PendingDestroy, PENDING_DESTROY_CAPACITY>> =
    SpinLock::new(FixedQueue::new());

/// Maximum number of entries written by one `SYS_VMM_LIST` call.
///
/// Mirrors [`VMM_LIST_MAX`] and the kernel world bound; clamping here keeps a
/// single syscall bounded even if the caller passes a huge capacity.
const MAX_LIST_ENTRIES: usize = VMM_LIST_MAX;

/// Maximum number of entries written by one `SYS_VMM_VCPU_LIST` call.
///
/// Mirrors [`VMM_VCPU_LIST_MAX`] and the kernel per-world vCPU bound; clamping
/// here keeps a single syscall bounded even if the caller passes a huge
/// capacity.
const MAX_VCPU_LIST_ENTRIES: usize = VMM_VCPU_LIST_MAX;

// The ABI bound must mirror the engine bound: reporting more would need more
// entries than a world can ever hold, and reporting fewer would truncate a
// per-world listing.
const _: () = assert!(VMM_VCPU_LIST_MAX == vm::MAX_VCPUS_PER_WORLD);

/// Rights of a world creator: read, write, revoke.
const VMM_OWNER: CapPermissions = CapPermissions {
    read: true,
    write: true,
    execute: false,
    grant: false,
    revoke: true,
};

/// Rights of a vCPU: read, write, execute (`RUN`).
const VCPU_OWNER: CapPermissions = CapPermissions {
    read: true,
    write: true,
    execute: true,
    grant: false,
    revoke: true,
};

/// `CREATE` remains a silo administration operation: creating a world is
/// not covered by an existing capability.
fn require_control() -> Result<(), SyscallError> {
    drain_pending_destruction();
    silo::require_silo_admin()
}

/// Queue last-reference world/vCPU teardown for a safe context.
pub(crate) fn defer_resource_destroy(resource_type: ResourceType, resource: u64) {
    let pending = match resource_type {
        ResourceType::Vmm => PendingDestroy::World(resource),
        ResourceType::Vcpu => PendingDestroy::Vcpu(resource),
        ResourceType::VmmMigration => PendingDestroy::Migration(resource),
        _ => return,
    };
    if PENDING_DESTROYS.lock().push_back(pending).is_err() {
        log::error!(
            "[vmm] deferred destruction queue full; leaking {:?} {}",
            resource_type,
            resource
        );
    }
}

fn requeue_pending_destroy(pending: PendingDestroy) {
    if PENDING_DESTROYS.lock().push_back(pending).is_err() {
        log::error!(
            "[vmm] deferred destruction queue full; dropping retry {:?}",
            pending
        );
    }
}

/// Destroy queued objects outside scheduler/capability-table locks.
///
/// VMM syscall and `/dev/vmm` entry points call this before doing new work.
/// Each entry present at the start of the call is attempted at most once;
/// retryable failures are queued for the next hook.
pub fn drain_pending_destruction() {
    let pending_count = PENDING_DESTROYS.lock().len();
    for _ in 0..pending_count {
        let Some(pending) = PENDING_DESTROYS.lock().pop_front() else {
            break;
        };
        let _lifecycle = crate::sync::lock_mutex(&VMM_LIFECYCLE);
        let retry = match pending {
            PendingDestroy::World(world) => match destroy_world_bounded(world) {
                Ok(()) => None,
                Err(error @ (SyscallError::TimedOut | SyscallError::Again))
                    if vm::get(world).is_some() =>
                {
                    log::warn!(
                        "[vmm] deferred world {} destruction retry queued: {:?}",
                        world,
                        error
                    );
                    Some(pending)
                }
                Err(error) => {
                    log::warn!(
                        "[vmm] deferred world {} destruction failed: {:?}",
                        world,
                        error
                    );
                    None
                }
            },
            PendingDestroy::Vcpu(vcpu) => match destroy_vcpu_bounded(vcpu) {
                Ok(()) => None,
                Err(error @ (SyscallError::TimedOut | SyscallError::Again))
                    if vm::get_vcpu_regs(vcpu).is_some() =>
                {
                    log::warn!(
                        "[vmm] deferred vCPU {} destruction retry queued: {:?}",
                        vcpu,
                        error
                    );
                    Some(pending)
                }
                Err(error) => {
                    log::warn!(
                        "[vmm] deferred vCPU {} destruction failed: {:?}",
                        vcpu,
                        error
                    );
                    None
                }
            },
            PendingDestroy::Migration(session) => {
                vm::migration_handle_closed(session);
                None
            }
        };
        if let Some(pending) = retry {
            requeue_pending_destroy(pending);
        }
    }
}

fn destroy_world_bounded(world: u64) -> Result<(), SyscallError> {
    let migration_session = vm::migration_session_of(world);
    match vm::destroy_timeout(world, DESTROY_TIMEOUT_NS) {
        Some(_) => {
            if let Some(session) = migration_session {
                revoke_resource_handles(ResourceType::VmmMigration, &[session]);
            }
            Ok(())
        }
        None if vm::get(world).is_some() => Err(SyscallError::TimedOut),
        None => Err(SyscallError::NotFound),
    }
}

fn destroy_vcpu_bounded(vcpu: u64) -> Result<(), SyscallError> {
    // Success means the slot was removed; an error while it remains registered
    // is retryable without forfeiting cleanup.
    match vm::destroy_vcpu_timeout(vcpu, DESTROY_TIMEOUT_NS) {
        Ok(()) => Ok(()),
        Err(_) if vm::get_vcpu_regs(vcpu).is_some() => Err(SyscallError::Again),
        Err(_) => Err(SyscallError::NotFound),
    }
}

fn revoke_resource_handles(resource_type: ResourceType, resources: &[u64]) {
    if resources.is_empty() {
        return;
    }
    let Some(task) = current_task_clone() else {
        return;
    };
    // SAFETY: the capability table is internally synchronized.
    let capabilities = unsafe { &*task.process.capabilities.get() };
    let _ = capabilities.remove_resources(resource_type, resources);
}

fn revoke_vcpu_handles(vcpus: &[u64]) {
    revoke_resource_handles(ResourceType::Vcpu, vcpus);
}

/// Installs a capability in the current task and returns its handle.
fn install_handle(
    resource_type: ResourceType,
    resource: u64,
    permissions: CapPermissions,
) -> Result<u64, SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    let capability = get_capability_manager().create_unregistered_capability(
        resource_type,
        resource as usize,
        permissions,
    );
    // SAFETY: the task's capability table is protected by the
    // `CapabilityTable` API; the pattern is identical to the other kernel
    // handle creations.
    let id = unsafe { (&*task.process.capabilities.get()).insert(capability) };
    Ok(id.as_u64())
}

/// Resolves a capability handle to an internal resource identifier.
fn resolve_handle(
    handle: u64,
    expected: ResourceType,
    required: CapPermissions,
) -> Result<u64, SyscallError> {
    if handle == 0 {
        return Err(SyscallError::InvalidArgument);
    }
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    // SAFETY: the table is internally synchronized.
    let capabilities = unsafe { &*task.process.capabilities.get() };
    let capability = capabilities
        .get_with_permissions(CapId::from_raw(handle), required)
        .ok_or(SyscallError::PermissionDenied)?;
    if capability.resource_type != expected {
        return Err(SyscallError::BadHandle);
    }
    Ok(capability.resource as u64)
}

/// Revokes a handle (removes the capability from the task and from the
/// global registry).
fn revoke_handle(handle: u64) {
    let Some(task) = current_task_clone() else {
        return;
    };
    // SAFETY: access under the protection of `CapabilityTable`; it is
    // internally synchronized.
    let capabilities = unsafe { &*task.process.capabilities.get() };
    let _ = capabilities.remove(CapId::from_raw(handle));
}

/// Resolves a world handle (`ResourceType::Vmm`).
fn vmm_world(handle: u64, required: CapPermissions) -> Result<u64, SyscallError> {
    drain_pending_destruction();
    resolve_handle(handle, ResourceType::Vmm, required)
}

/// Resolves a vCPU handle (`ResourceType::Vcpu`).
fn vcpu_target(handle: u64, required: CapPermissions) -> Result<u64, SyscallError> {
    drain_pending_destruction();
    resolve_handle(handle, ResourceType::Vcpu, required)
}

fn read_struct<T: Copy>(ptr: u64) -> Result<T, SyscallError> {
    if ptr == 0 {
        return Err(SyscallError::Fault);
    }
    let size = core::mem::size_of::<T>();
    let mut raw = [0u8; MAX_STRUCT];
    if size == 0 || size > raw.len() {
        return Err(SyscallError::InvalidArgument);
    }
    let slice = UserSliceRead::new(ptr, size)?;
    if slice.copy_to(&mut raw[..size]) != size {
        return Err(SyscallError::Fault);
    }
    // SAFETY: `raw[..size]` is fully initialized and `T: Copy`.
    Ok(unsafe { core::ptr::read_unaligned(raw.as_ptr() as *const T) })
}

fn struct_bytes<T: Copy>(value: &T) -> &[u8] {
    // SAFETY: `value` is a valid reference and `T: Copy`; all bit patterns may
    // be inspected as bytes.
    unsafe {
        core::slice::from_raw_parts(value as *const T as *const u8, core::mem::size_of::<T>())
    }
}

fn write_struct_to<T: Copy>(
    out: &UserSliceWrite,
    offset: usize,
    value: &T,
) -> Result<(), SyscallError> {
    let copied = out.copy_from_offset(offset, struct_bytes(value));
    if copied != core::mem::size_of::<T>() {
        return Err(SyscallError::Fault);
    }
    Ok(())
}

/// SYS_VMM_CREATE (560): creates a virtual world.
pub fn sys_vmm_create(name_ptr: u64, name_len: u64, silo_id: u64) -> Result<u64, SyscallError> {
    require_control()?;
    if !s9vm::detected() {
        return Err(SyscallError::NotSupported);
    }
    if name_len == 0 || name_len > vm::NAME_MAX as u64 {
        return Err(SyscallError::InvalidArgument);
    }
    if silo_id > u32::MAX as u64 {
        return Err(SyscallError::InvalidArgument);
    }
    let mut name = [0u8; vm::NAME_MAX];
    let slice = UserSliceRead::new(name_ptr, name_len as usize)?;
    if slice.copy_to(&mut name[..name_len as usize]) != name_len as usize {
        return Err(SyscallError::Fault);
    }
    let record =
        vm::create(&name[..name_len as usize], silo_id as u32).ok_or(SyscallError::OutOfMemory)?;
    match install_handle(ResourceType::Vmm, record.id, VMM_OWNER) {
        Ok(handle) => Ok(handle),
        Err(error) => {
            let _ = destroy_world_bounded(record.id);
            Err(error)
        }
    }
}

/// SYS_VMM_DESTROY (561): destroys a world.
pub fn sys_vmm_destroy(vmm_handle: u64) -> Result<u64, SyscallError> {
    drain_pending_destruction();
    let _lifecycle = crate::sync::lock_mutex(&VMM_LIFECYCLE);
    let required = CapPermissions {
        revoke: true,
        ..VMM_OWNER
    };
    let world = resolve_handle(vmm_handle, ResourceType::Vmm, required)?;
    let vcpus: Vec<u64> = vm::vcpu_snapshots(world)
        .unwrap_or_default()
        .into_iter()
        .map(|snapshot| snapshot.id)
        .collect();
    destroy_world_bounded(world)?;
    revoke_vcpu_handles(&vcpus);
    revoke_handle(vmm_handle);
    Ok(0)
}

/// SYS_VMM_MAP_MEM (562): maps guest RAM into a world.
///
/// `perms`: bits 1 = read, 2 = write, 4 = execute (0 = read).
/// `memtype`: must be 0 (write-back). Other EPT memory types are rejected until
/// the engine actually programs them.
pub fn sys_vmm_map_mem(
    vmm_id: u64,
    gpa: u64,
    len: u64,
    perms: u64,
    memtype: u64,
) -> Result<u64, SyscallError> {
    let required = CapPermissions {
        write: true,
        ..CapPermissions::none()
    };
    let world = vmm_world(vmm_id, required)?;
    let caps = s9vm::detect().ok_or(SyscallError::NotSupported)?;
    if perms > 0b111 || memtype != 0 {
        return Err(SyscallError::InvalidArgument);
    }
    vm::map_memory(world, &caps, gpa, len, perms as u32, memtype as u8).map_err(map_vm_error)
}

/// SYS_VMM_SET_REGS (563): writes a vCPU's register block.
pub fn sys_vmm_set_regs(vcpu_handle: u64, regs_ptr: u64) -> Result<u64, SyscallError> {
    let required = CapPermissions {
        write: true,
        ..CapPermissions::none()
    };
    let vcpu = vcpu_target(vcpu_handle, required)?;
    let regs: VmmRegs = read_struct(regs_ptr)?;
    vm::set_vcpu_regs(vcpu, &regs).map_err(map_vcpu_error)?;
    Ok(0)
}

/// SYS_VMM_GET_REGS (564): reads a vCPU's register block.
pub fn sys_vmm_get_regs(vcpu_handle: u64, regs_ptr: u64) -> Result<u64, SyscallError> {
    let required = CapPermissions {
        read: true,
        ..CapPermissions::none()
    };
    let vcpu = vcpu_target(vcpu_handle, required)?;
    let out = UserSliceWrite::new(regs_ptr, core::mem::size_of::<VmmRegs>())?;
    let regs = vm::get_vcpu_regs(vcpu).ok_or(SyscallError::NotFound)?;
    write_struct_to(&out, 0, &regs)?;
    Ok(0)
}

/// SYS_VMM_CREATE_VCPU (570): creates a logical vCPU in a world.
pub fn sys_vmm_create_vcpu(vmm_handle: u64, apic_id: u64) -> Result<u64, SyscallError> {
    drain_pending_destruction();
    let _lifecycle = crate::sync::lock_mutex(&VMM_LIFECYCLE);
    let required = CapPermissions {
        write: true,
        ..CapPermissions::none()
    };
    let world = resolve_handle(vmm_handle, ResourceType::Vmm, required)?;
    if apic_id > u8::MAX as u64 {
        return Err(SyscallError::InvalidArgument);
    }
    if vm::vcpu_snapshots(world)
        .unwrap_or_default()
        .iter()
        .any(|snapshot| snapshot.apic_id == apic_id as u32)
    {
        return Err(SyscallError::AlreadyExists);
    }
    let vcpu = vm::create_vcpu(world, apic_id as u32).map_err(map_vcpu_error)?;
    match install_handle(ResourceType::Vcpu, vcpu, VCPU_OWNER) {
        Ok(handle) => Ok(handle),
        Err(error) => {
            let _ = destroy_vcpu_bounded(vcpu);
            Err(error)
        }
    }
}

/// SYS_VMM_DESTROY_VCPU (571): destroys a logical vCPU.
pub fn sys_vmm_destroy_vcpu(vcpu_handle: u64) -> Result<u64, SyscallError> {
    drain_pending_destruction();
    let _lifecycle = crate::sync::lock_mutex(&VMM_LIFECYCLE);
    let required = CapPermissions {
        revoke: true,
        ..VCPU_OWNER
    };
    let vcpu = resolve_handle(vcpu_handle, ResourceType::Vcpu, required)?;
    destroy_vcpu_bounded(vcpu)?;
    revoke_handle(vcpu_handle);
    Ok(0)
}

/// SYS_VMM_RUN (565): runs a vCPU until the next "policy" exit and pushes
/// the event onto the world's queue.
///
/// The call blocks, without a time limit, until a policy exit, a pause
/// (`EAGAIN`) or the destruction of the vCPU. A caller that wants to stop a
/// long-running guest does so from another thread.
pub fn sys_vmm_run(vcpu_handle: u64) -> Result<u64, SyscallError> {
    let required = CapPermissions {
        execute: true,
        write: true,
        ..CapPermissions::none()
    };
    let vcpu = vcpu_target(vcpu_handle, required)?;
    // shortcut: a signal does not interrupt this wait (SIGKILL does); add an
    // EINTR path when a daemon needs to cancel RUN by signal.
    vm::request_run(vcpu).map_err(map_run_error)?;
    Ok(0)
}

/// SYS_VMM_INJECT_IRQ (566): schedules the injection of an external
/// interrupt into a vCPU; it will be delivered on the next guest entry.
///
/// `vector` must be a valid vector (0..=255). The injection is deferred:
/// the vector is stored in the vCPU and written to the control block on the
/// next `RUN`.
pub fn sys_vmm_inject_irq(vcpu_handle: u64, vector: u64) -> Result<u64, SyscallError> {
    let required = CapPermissions {
        write: true,
        ..CapPermissions::none()
    };
    let vcpu = vcpu_target(vcpu_handle, required)?;
    if vector > u8::MAX as u64 {
        return Err(SyscallError::InvalidArgument);
    }
    vm::inject_irq(vcpu, vector as u8).map_err(map_vcpu_error)?;
    Ok(0)
}

/// SYS_VMM_EXIT_HANDLER (567): pops an exit event.
///
/// Returns 1 if an event was written, 0 if the queue is empty.
pub fn sys_vmm_exit_handler(vmm_handle: u64, event_ptr: u64) -> Result<u64, SyscallError> {
    let required = CapPermissions {
        read: true,
        ..CapPermissions::none()
    };
    let world = vmm_world(vmm_handle, required)?;
    let out = UserSliceWrite::new(
        event_ptr,
        core::mem::size_of::<strat9_abi::vmm::VmmExitEvent>(),
    )?;
    let event = match vm::pop_exit(world) {
        Ok(event) => event,
        Err(()) => return Ok(0),
    };
    write_struct_to(&out, 0, &event)?;
    Ok(1)
}

/// SYS_VMM_IRQ_WAIT (568): waits for a vCPU exit event.
///
/// Returns 1 if an event is available, 0 if `timeout_ns` expires first
/// (`timeout_ns = 0` tests immediately).
pub fn sys_vmm_irq_wait(vcpu_handle: u64, timeout_ns: u64) -> Result<u64, SyscallError> {
    let required = CapPermissions {
        read: true,
        ..CapPermissions::none()
    };
    let vcpu = vcpu_target(vcpu_handle, required)?;
    let ready = vm::wait_exit(vcpu, timeout_ns).map_err(map_vcpu_error)?;
    Ok(u64::from(ready))
}

/// SYS_VMM_SET_CPUID_POLICY (573): replaces the guest CPU description of a
/// world.
///
/// `arg1` is the world capability handle (write permission required) and
/// `arg2` a pointer to a [`VmmCpuidPolicy`]. The policy belongs to the world
/// and applies from the next guest entry: every vCPU of the world then
/// observes the same CPU. A feature bit the engine refuses (nested
/// virtualization) is silently cleared, and a zero numeric field or feature
/// mask keeps the engine default, so a caller can tune only what it cares
/// about.
pub fn sys_vmm_set_cpuid_policy(vmm_handle: u64, policy_ptr: u64) -> Result<u64, SyscallError> {
    let required = CapPermissions {
        write: true,
        ..CapPermissions::none()
    };
    let world = vmm_world(vmm_handle, required)?;
    let request: VmmCpuidPolicy = read_struct(policy_ptr)?;
    if request.abi_version != VMM_ABI_VERSION {
        return Err(SyscallError::InvalidArgument);
    }
    let policy = cpuid_policy_from_abi(&request)?;
    if !vm::set_cpuid_policy(world, policy) {
        return Err(SyscallError::NotFound);
    }
    Ok(0)
}

/// SYS_VMM_MAP_IOMMU (572): programs the device translation domain of a
/// world.
///
/// `arg1` = VMM capability handle (write permission required),
/// `arg2` = pointer to a [`VmmIommuMap`]. Exactly one of
/// [`iommu_flags::MAP`] / [`iommu_flags::UNMAP`] must be set; `REQUIRE_2M`
/// additionally enforces 2 MiB alignment on both the IOVA range and the
/// backing host memory.
///
/// `MAP`: every IOVA page of the request is resolved through the world's
/// guest memory; an address not backed by mapped guest RAM returns `ENOENT`
/// and nothing is installed (all-or-nothing). The device is bound to the
/// world domain. `UNMAP`: the range must have been installed with the same
/// leaf size, otherwise `ENOENT`.
///
/// Never returns a host physical address: the translation is kernel-side
/// only.
///
/// When the host VT-d backend is ready, the kernel also mirrors the mapping
/// into the host shadow tables (best effort, after the world registry lock is
/// released). Backend absence or a hardware programming failure is logged and
/// does **not** change the syscall result: the software model is
/// authoritative.
pub fn sys_vmm_map_iommu(vmm_handle: u64, req_ptr: u64) -> Result<u64, SyscallError> {
    let required = CapPermissions {
        write: true,
        ..CapPermissions::none()
    };
    let world = vmm_world(vmm_handle, required)?;
    let request: VmmIommuMap = read_struct(req_ptr)?;
    if request.abi_version != VMM_ABI_VERSION || request.reserved != 0 {
        return Err(SyscallError::InvalidArgument);
    }
    if request.flags & !iommu_flags::ALL != 0 {
        return Err(SyscallError::InvalidArgument);
    }
    let map = request.flags & iommu_flags::MAP != 0;
    let unmap = request.flags & iommu_flags::UNMAP != 0;
    // Exactly one operation; MAP|UNMAP or neither is a caller bug.
    if map == unmap {
        return Err(SyscallError::InvalidArgument);
    }
    let require_2m = request.flags & iommu_flags::REQUIRE_2M != 0;
    if request.length == 0 || request.length > VMM_IOMMU_MAX_MAP_BYTES {
        return Err(SyscallError::InvalidArgument);
    }
    if request.iova % 4096 != 0 || request.length % 4096 != 0 {
        return Err(SyscallError::InvalidArgument);
    }
    if require_2m
        && (request.iova % (2 * 1024 * 1024) != 0 || request.length % (2 * 1024 * 1024) != 0)
    {
        return Err(SyscallError::InvalidArgument);
    }

    if map {
        // Permission bits 1 = read, 2 = write, 4 = execute; at least one bit
        // and no reserved bit.
        if request.perms == 0 || request.perms & !0x7 != 0 {
            return Err(SyscallError::InvalidArgument);
        }
        let perms = crate::s9vm::mmu::Perms {
            read: request.perms & 0x1 != 0,
            write: request.perms & 0x2 != 0,
            execute: request.perms & 0x4 != 0,
        };
        vm::iommu_map(
            world,
            request.iova,
            request.length,
            perms,
            require_2m,
            request.device,
        )
        .map_err(map_iommu_error)?;
    } else {
        vm::iommu_unmap(
            world,
            request.iova,
            request.length,
            require_2m,
            request.device,
        )
        .map_err(map_iommu_error)?;
    }
    Ok(0)
}

/// Maps an IOMMU model error to the syscall ABI.
///
/// `InvalidRange`→`EINVAL`, `Overlap`→`EEXIST`, `NotMapped`→`ENOENT`,
/// quota/domain exhaustion→`ENOMEM`, unknown world/domain→`EBADF`.
/// SYS_VMM_IOMMU_PASSTHROUGH (598): enables/disables identity IOMMU
/// passthrough for one device of a world.
pub fn sys_vmm_iommu_passthrough(
    vmm_handle: u64,
    req_ptr: u64,
) -> Result<u64, SyscallError> {
    let required = CapPermissions {
        write: true,
        ..CapPermissions::none()
    };
    let world = vmm_world(vmm_handle, required)?;
    let request: VmmIommuPassthrough = read_struct(req_ptr)?;
    if request.abi_version != VMM_ABI_VERSION || request.reserved != 0 {
        return Err(SyscallError::InvalidArgument);
    }
    if request.flags & !iommu_passthrough_flags::ALL != 0 {
        return Err(SyscallError::InvalidArgument);
    }
    let enable = request.flags & iommu_passthrough_flags::ENABLE != 0;
    if enable && (request.perms == 0 || request.perms & !0x7 != 0) {
        return Err(SyscallError::InvalidArgument);
    }
    let perms = crate::s9vm::mmu::Perms {
        read: request.perms & 0x1 != 0,
        write: request.perms & 0x2 != 0,
        execute: request.perms & 0x4 != 0,
    };
    vm::iommu_set_passthrough(world, request.device, perms, enable)
        .map_err(map_iommu_error)?;
    Ok(0)
}

fn map_iommu_error(error: IommuError) -> SyscallError {
    match error {
        IommuError::InvalidRange => SyscallError::InvalidArgument,
        IommuError::Overlap => SyscallError::AlreadyExists,
        IommuError::NotMapped => SyscallError::NotFound,
        IommuError::QuotaExceeded | IommuError::TooManyDomains => SyscallError::OutOfMemory,
        IommuError::UnknownDomain => SyscallError::BadHandle,
        IommuError::AlreadyBound => SyscallError::AlreadyExists,
    }
}

/// SYS_VMM_PAUSE (575): pauses a world.
pub fn sys_vmm_pause(vmm_handle: u64) -> Result<u64, SyscallError> {
    let required = CapPermissions {
        write: true,
        ..CapPermissions::none()
    };
    let world = vmm_world(vmm_handle, required)?;
    vm::pause(world).map_err(map_vm_error)?;
    Ok(0)
}

/// SYS_VMM_RESUME (576): resumes a paused world.
pub fn sys_vmm_resume(vmm_handle: u64) -> Result<u64, SyscallError> {
    let required = CapPermissions {
        write: true,
        ..CapPermissions::none()
    };
    let world = vmm_world(vmm_handle, required)?;
    vm::resume(world).map_err(map_vm_error)?;
    Ok(0)
}

/// SYS_VMM_SET_AFFINITY (577): sets the soft CPU affinity mask of a vCPU.
///
/// `arg1` is the vCPU capability handle (write permission required), `arg2`
/// the CPU bitmask (`0` = no preference; bit `N` = CPU `N` preferred).
pub fn sys_vmm_set_affinity(vcpu_handle: u64, mask: u64) -> Result<u64, SyscallError> {
    let required = CapPermissions {
        write: true,
        ..CapPermissions::none()
    };
    let vcpu = vcpu_target(vcpu_handle, required)?;
    vm::set_vcpu_affinity(vcpu, mask).map_err(map_vcpu_error)?;
    Ok(0)
}

/// SYS_VMM_INJECT_NMI (578): schedules an NMI for the next `RUN`.
pub fn sys_vmm_inject_nmi(vcpu_handle: u64) -> Result<u64, SyscallError> {
    let required = CapPermissions {
        write: true,
        ..CapPermissions::none()
    };
    let vcpu = vcpu_target(vcpu_handle, required)?;
    vm::inject_nmi(vcpu).map_err(map_vcpu_error)?;
    Ok(0)
}

/// SYS_VMM_DEBUG_DUMP (579): logs an engine snapshot.
///
/// Serializes a summary of the worlds and their vCPUs to the kernel output
/// (serial / log), then returns 0. No data is copied to user space: this is a
/// diagnostic tool.
pub fn sys_vmm_debug_dump(_vmm_handle: u64) -> Result<u64, SyscallError> {
    require_control()?;
    crate::s9vm::vm::debug_dump();
    Ok(0)
}

/// SYS_VMM_EXIT_COMPLETE (580): completes an exit emulated by the policy.
///
/// `value` is written to the guest `RAX` and `advance` bytes are added to the
/// guest `RIP` (0 for I/O exits, instruction length for MMIO/EPT exits).
pub fn sys_vmm_exit_complete(
    vcpu_handle: u64,
    value: u64,
    advance: u64,
) -> Result<u64, SyscallError> {
    let required = CapPermissions {
        write: true,
        ..CapPermissions::none()
    };
    let vcpu = vcpu_target(vcpu_handle, required)?;
    if advance > 15 {
        // Longest x86 instruction is 15 bytes.
        return Err(SyscallError::InvalidArgument);
    }
    vm::complete_exit(vcpu, value, advance).map_err(map_vcpu_error)?;
    Ok(0)
}

/// Maximum bytes transferred by one console syscall.
const MAX_CONSOLE_IO: u64 = 64 * 1024;

/// SYS_VMM_CONSOLE_INPUT (581): queues bytes for the guest console.
pub fn sys_vmm_console_input(vmm_handle: u64, buf_ptr: u64, len: u64) -> Result<u64, SyscallError> {
    let world = vmm_world(vmm_handle, VMM_OWNER)?;
    if len == 0 || len > MAX_CONSOLE_IO || buf_ptr == 0 {
        return Err(SyscallError::InvalidArgument);
    }
    let mut bytes = alloc::vec![0u8; len as usize];
    let slice = UserSliceRead::new(buf_ptr, len as usize)?;
    if slice.copy_to(&mut bytes) != len as usize {
        return Err(SyscallError::Fault);
    }
    let queued = vm::push_console_input(world, &bytes).map_err(|_| SyscallError::NotFound)?;
    Ok(queued as u64)
}

/// SYS_VMM_CONSOLE_OUTPUT (582): drains console output bytes.
pub fn sys_vmm_console_output(
    vmm_handle: u64,
    buf_ptr: u64,
    len: u64,
) -> Result<u64, SyscallError> {
    let world = vmm_world(vmm_handle, VMM_OWNER)?;
    if len == 0 || len > MAX_CONSOLE_IO || buf_ptr == 0 {
        return Err(SyscallError::InvalidArgument);
    }
    let mut bytes = alloc::vec![0u8; len as usize];
    let out = UserSliceWrite::new(buf_ptr, len as usize)?;
    let count = vm::read_console_output(world, &mut bytes).map_err(|_| SyscallError::NotFound)?;
    if count > 0 && out.copy_from(&bytes[..count]) != count {
        return Err(SyscallError::Fault);
    }
    Ok(count as u64)
}

/// SYS_VMM_BOOT_INFO (583): writes the guest boot-information page.
pub fn sys_vmm_boot_info(vmm_handle: u64, gpa: u64) -> Result<u64, SyscallError> {
    let world = vmm_world(vmm_handle, VMM_OWNER)?;
    vm::write_boot_info(world, gpa).map_err(|error| match error {
        vm::VmError::Unknown => SyscallError::NotFound,
        _ => SyscallError::InvalidArgument,
    })?;
    Ok(0)
}

/// Maps display-layer errors to syscall errors.
///
/// A sequence mismatch is reported as `EAGAIN` (retryable after refreshing
/// `INFO`) rather than `EBUSY`.
fn map_display_error(error: VmError) -> SyscallError {
    match error {
        VmError::Unknown => SyscallError::NotFound,
        VmError::Busy => SyscallError::Again,
        other => map_vm_error(other),
    }
}

/// Maximum display input events accepted by one `SYS_VMM_DISPLAY_INPUT` call.
const MAX_DISPLAY_INPUT_EVENTS: u64 = 64;

/// SYS_VMM_DISPLAY_INFO (605): synchronizes and returns the display snapshot.
pub fn sys_vmm_display_info(vmm_handle: u64, out_ptr: u64) -> Result<u64, SyscallError> {
    let world = vmm_world(vmm_handle, VMM_OWNER)?;
    let mut info = VmmDisplayInfo::default();
    vm::display_info(world, &mut info).map_err(map_display_error)?;
    let out = UserSliceWrite::new(out_ptr, core::mem::size_of::<VmmDisplayInfo>())?;
    write_struct_to(&out, 0, &info)?;
    Ok(0)
}

/// SYS_VMM_DISPLAY_READ (606): reads a bounded rectangle of the display.
pub fn sys_vmm_display_read(
    vmm_handle: u64,
    req_ptr: u64,
    out_ptr: u64,
    out_len: u64,
) -> Result<u64, SyscallError> {
    let world = vmm_world(vmm_handle, VMM_OWNER)?;
    if out_ptr == 0 || out_len == 0 || out_len > VMM_DISPLAY_MAX_READ as u64 {
        return Err(SyscallError::InvalidArgument);
    }
    let request: VmmDisplayReadRequest = read_struct(req_ptr)?;
    let mut bytes = alloc::vec![0u8; out_len as usize];
    let count = vm::display_read(world, &request, &mut bytes).map_err(map_display_error)?;
    if count > 0 {
        let out = UserSliceWrite::new(out_ptr, count)?;
        if out.copy_from(&bytes[..count]) != count {
            return Err(SyscallError::Fault);
        }
    }
    Ok(count as u64)
}

/// SYS_VMM_DISPLAY_INPUT (607): queues display input events for a world.
pub fn sys_vmm_display_input(
    vmm_handle: u64,
    abi_version: u64,
    events_ptr: u64,
    count: u64,
) -> Result<u64, SyscallError> {
    let world = vmm_world(vmm_handle, VMM_OWNER)?;
    if abi_version != VMM_DISPLAY_ABI_VERSION as u64 {
        return Err(SyscallError::InvalidArgument);
    }
    if events_ptr == 0 || count == 0 || count > MAX_DISPLAY_INPUT_EVENTS {
        return Err(SyscallError::InvalidArgument);
    }
    let event_size = core::mem::size_of::<VmmDisplayInputEvent>();
    let total = (count as usize)
        .checked_mul(event_size)
        .ok_or(SyscallError::InvalidArgument)?;
    let mut raw = alloc::vec![0u8; total];
    let input = UserSliceRead::new(events_ptr, total)?;
    if input.copy_to(&mut raw) != total {
        return Err(SyscallError::Fault);
    }
    let mut events = Vec::with_capacity(count as usize);
    for chunk in raw.chunks_exact(event_size) {
        // SAFETY: `chunk` is `event_size` bytes; `VmmDisplayInputEvent` is a
        // `repr(C)` Copy plain-old-data type and `read_unaligned` accepts any
        // alignment.
        events.push(unsafe {
            core::ptr::read_unaligned(chunk.as_ptr() as *const VmmDisplayInputEvent)
        });
    }
    let stored = vm::display_input(world, &events).map_err(map_display_error)?;
    Ok(stored as u64)
}

/// Resolves the scope of a `SYS_VMM_LIST` call.
///
/// Returns `None` for a silo-administrator global listing (`handle == 0`),
/// or `Some(silo_id)` when the caller holds a VMM capability: the listing is
/// then restricted to the worlds owned by that world's silo. This keeps the
/// call capability-gated while allowing a supervisor to enumerate its own
/// worlds without knowing their opaque identifiers.
fn list_scope(vmm_handle: u64) -> Result<Option<u32>, SyscallError> {
    if vmm_handle == 0 {
        require_control()?;
        return Ok(None);
    }
    let required = CapPermissions {
        read: true,
        ..CapPermissions::none()
    };
    let world = vmm_world(vmm_handle, required)?;
    let record = vm::get(world).ok_or(SyscallError::NotFound)?;
    Ok(Some(record.silo_id))
}

/// SYS_VMM_LIST (584): enumerates worlds into a caller buffer.
///
/// Returns the total number of matching worlds. At most `capacity` entries
/// are written, clamped to [`MAX_LIST_ENTRIES`]; the buffer range is
/// overflow-checked before any copy. `capacity == 0` is a count query and
/// accepts a null buffer.
pub fn sys_vmm_list(vmm_handle: u64, entries_ptr: u64, capacity: u64) -> Result<u64, SyscallError> {
    let scope = list_scope(vmm_handle)?;

    let worlds: alloc::vec::Vec<vm::WorldRecord> = {
        let all = vm::list();
        match scope {
            None => all,
            Some(silo_id) => all
                .into_iter()
                .filter(|record| record.silo_id == silo_id)
                .collect(),
        }
    };
    let total = worlds.len();

    if capacity == 0 {
        // Count query: no buffer required, nothing is written.
        return Ok(total as u64);
    }
    if entries_ptr == 0 {
        return Err(SyscallError::Fault);
    }

    let requested = core::cmp::min(capacity, MAX_LIST_ENTRIES as u64) as usize;
    let to_write = core::cmp::min(requested, total);
    let entry_size = core::mem::size_of::<VmmWorldEntry>();
    let out_len = to_write
        .checked_mul(entry_size)
        .ok_or(SyscallError::InvalidArgument)?;
    let out = UserSliceWrite::new(entries_ptr, out_len)?;

    for (index, record) in worlds.iter().take(to_write).enumerate() {
        let mut entry = VmmWorldEntry {
            abi_version: VMM_ABI_VERSION,
            state: record.state,
            vmm_id: record.id,
            silo_id: record.silo_id,
            vcpu_count: record.vcpu_count,
            mapped_pages: record.mapped_pages,
            ..VmmWorldEntry::default()
        };
        let length = record.name_slice().len().min(VMM_NAME_MAX);
        entry.name[..length].copy_from_slice(&record.name_slice()[..length]);
        entry.name_len = length as u32;
        write_struct_to(&out, index * entry_size, &entry)?;
    }

    Ok(total as u64)
}

/// SYS_VMM_STATS (585): writes the cumulative counters of a world.
///
/// The capability check is the same as `INFO`: read access on the world
/// handle. `exits_pending` is sampled atomically with respect to the event
/// queue lock; the other counters are diagnostics and may be slightly stale.
pub fn sys_vmm_stats(vmm_handle: u64, out_ptr: u64) -> Result<u64, SyscallError> {
    let required = CapPermissions {
        read: true,
        ..CapPermissions::none()
    };
    let world = vmm_world(vmm_handle, required)?;
    let out_slice = UserSliceWrite::new(out_ptr, core::mem::size_of::<VmmWorldStats>())?;
    let record = vm::get(world).ok_or(SyscallError::NotFound)?;
    let stats = vm::stats(world).ok_or(SyscallError::NotFound)?;
    let exits_pending = vm::exit_count(world).ok_or(SyscallError::NotFound)?;
    let paused = if vm::is_paused(world) { 1 } else { 0 };

    let out = VmmWorldStats {
        abi_version: VMM_ABI_VERSION,
        paused,
        vmm_id: record.id,
        runs: stats.runs,
        policy_exits: stats.policy_exits,
        emulated_exits: stats.emulated_exits,
        emulated_io: stats.emulated_io,
        emulated_mmio: stats.emulated_mmio,
        emulated_msr: stats.emulated_msr,
        injected_interrupts: stats.injected_interrupts,
        windows_armed: stats.windows_armed,
        timer_exits: stats.timer_exits,
        exits_pending: exits_pending as u64,
    };
    write_struct_to(&out_slice, 0, &out)?;
    Ok(0)
}

/// SYS_VMM_LOAD_IMAGE (586): loads an ELF64 guest image into a world.
///
/// The output range is validated before loading. The image bytes are copied
/// out of the caller address space first, so a malformed pointer is rejected
/// before any guest page is mapped. On success the relocated entry point and
/// loaded span are written as a [`VmmImageInfo`]. The loader is transactional:
/// a failed load rolls back mappings installed by this call and leaves the
/// world intact.
pub fn sys_vmm_load_image(
    vmm_handle: u64,
    gpa: u64,
    image_ptr: u64,
    image_len: u64,
    out_ptr: u64,
) -> Result<u64, SyscallError> {
    let required = CapPermissions {
        write: true,
        ..CapPermissions::none()
    };
    let world = vmm_world(vmm_handle, required)?;
    let caps = s9vm::detect().ok_or(SyscallError::NotSupported)?;
    if image_len == 0 || image_len > MAX_IMAGE_BYTES {
        return Err(SyscallError::InvalidArgument);
    }
    let out = UserSliceWrite::new(out_ptr, core::mem::size_of::<VmmImageInfo>())?;
    // Allocate before validating/copying user memory; the pinned slice then
    // remains stable even if another thread changes the mapping.
    let mut image = vec![0u8; image_len as usize];
    let slice = UserSliceRead::new(image_ptr, image_len as usize)?;
    if slice.copy_to(&mut image) != image_len as usize {
        return Err(SyscallError::Fault);
    }
    if gpa % crate::s9vm::mmu::PAGE_SIZE != 0 {
        return Err(SyscallError::InvalidArgument);
    }
    let loaded = vm::load_image(world, &caps, &image, gpa).map_err(map_vm_error)?;
    let info = VmmImageInfo {
        abi_version: VMM_ABI_VERSION,
        entry: loaded.entry,
        image_base: loaded.image_base,
        span_min: loaded.span_min,
        span_max: loaded.span_max,
        ..VmmImageInfo::default()
    };
    write_struct_to(&out, 0, &info)?;
    Ok(0)
}

/// SYS_VMM_LOAD_LINUX (616): loads a Linux `bzImage` (64-bit boot protocol)
/// into a world.
///
/// The request structure and the image, command line and optional initrd are
/// copied out of the caller address space before any guest page is mapped.
/// All lengths are bounded by the ABI constants; the loader is transactional.
/// On success the boot hand-off state is written as a [`VmmLinuxInfo`].
pub fn sys_vmm_load_linux(
    vmm_handle: u64,
    req_ptr: u64,
    out_ptr: u64,
) -> Result<u64, SyscallError> {
    let required = CapPermissions {
        write: true,
        ..CapPermissions::none()
    };
    let world = vmm_world(vmm_handle, required)?;
    let caps = s9vm::detect().ok_or(SyscallError::NotSupported)?;
    let request: VmmLinuxRequest = read_struct(req_ptr)?;
    if request.abi_version != VMM_LINUX_ABI_VERSION || request.reserved != 0 {
        return Err(SyscallError::InvalidArgument);
    }
    if request.image_len == 0
        || request.image_len > VMM_LINUX_IMAGE_MAX as u64
        || request.cmdline_len > VMM_LINUX_CMDLINE_MAX as u64
        || request.initrd_len > VMM_LINUX_INITRD_MAX as u64
    {
        return Err(SyscallError::InvalidArgument);
    }
    let out = UserSliceWrite::new(out_ptr, core::mem::size_of::<VmmLinuxInfo>())?;

    let mut image = vec![0u8; request.image_len as usize];
    let image_slice = UserSliceRead::new(request.image_ptr, image.len())?;
    if image_slice.copy_to(&mut image) != image.len() {
        return Err(SyscallError::Fault);
    }
    let mut cmdline = vec![0u8; request.cmdline_len as usize];
    if !cmdline.is_empty() {
        let slice = UserSliceRead::new(request.cmdline_ptr, cmdline.len())?;
        if slice.copy_to(&mut cmdline) != cmdline.len() {
            return Err(SyscallError::Fault);
        }
    }
    let mut initrd = vec![0u8; request.initrd_len as usize];
    if !initrd.is_empty() {
        let slice = UserSliceRead::new(request.initrd_ptr, initrd.len())?;
        if slice.copy_to(&mut initrd) != initrd.len() {
            return Err(SyscallError::Fault);
        }
    }
    let loaded = vm::load_linux_boot(
        world,
        &caps,
        &image,
        &cmdline,
        if initrd.is_empty() {
            None
        } else {
            Some(initrd.as_slice())
        },
    )
    .map_err(map_vm_error)?;
    let info = VmmLinuxInfo {
        abi_version: VMM_LINUX_ABI_VERSION,
        gdt_limit: loaded.gdt_limit,
        entry: loaded.entry,
        boot_params_gpa: loaded.boot_params_gpa,
        gdt_gpa: loaded.gdt_gpa,
        stack_top: loaded.stack_top,
        cr3: loaded.cr3,
        kernel_base: loaded.kernel_base,
        kernel_end: loaded.kernel_end,
        initrd_gpa: loaded.initrd_gpa,
        span_min: loaded.span_min,
        span_max: loaded.span_max,
    };
    write_struct_to(&out, 0, &info)?;
    Ok(0)
}

/// SYS_VMM_ACPI (587): writes the firmware description tables of a world.
///
/// The tables describe the world's vCPUs and the I/O APIC and are placed at
/// `gpa` (16-byte aligned, conventionally [`vm::ACPI_GPA`]). Returns 0.
pub fn sys_vmm_acpi(vmm_handle: u64, gpa: u64) -> Result<u64, SyscallError> {
    let required = CapPermissions {
        write: true,
        ..CapPermissions::none()
    };
    let world = vmm_world(vmm_handle, required)?;
    let caps = s9vm::detect().ok_or(SyscallError::NotSupported)?;
    vm::write_acpi(world, &caps, gpa).map_err(map_vm_error)?;
    Ok(0)
}

/// SYS_VMM_BOOT_PARAMS (590): writes the guest boot-parameter block.
///
/// The block is built from the world's mapped regions and its device model and
/// copied into guest memory at `gpa` (page aligned). Returns 0.
pub fn sys_vmm_boot_params(vmm_handle: u64, gpa: u64) -> Result<u64, SyscallError> {
    let required = CapPermissions {
        write: true,
        ..CapPermissions::none()
    };
    let world = vmm_world(vmm_handle, required)?;
    vm::write_boot_params(world, gpa).map_err(map_vm_error)?;
    Ok(0)
}

/// SYS_VMM_LOAD_MODULE (591): loads a module/initrd blob into a world.
///
/// The bytes are copied out of the caller address space first (so a malformed
/// pointer is rejected before any guest page is mapped), validated against the
/// 16 MiB `UserSlice` bound, then mapped read/write at the page-aligned `gpa` and
/// copied verbatim. The world records at most four ranges; the range is
/// published by `SYS_VMM_BOOT_PARAMS`. The loader is transactional: a failed
/// load rolls back any mapping installed by this call and leaves the world
/// intact. Returns 0.
pub fn sys_vmm_load_module(
    vmm_handle: u64,
    gpa: u64,
    module_ptr: u64,
    module_len: u64,
) -> Result<u64, SyscallError> {
    let required = CapPermissions {
        write: true,
        ..CapPermissions::none()
    };
    let world = vmm_world(vmm_handle, required)?;
    let caps = s9vm::detect().ok_or(SyscallError::NotSupported)?;
    if module_len == 0 || module_len > VMM_MODULE_MAX_BYTES as u64 {
        return Err(SyscallError::InvalidArgument);
    }
    if gpa % crate::s9vm::mmu::PAGE_SIZE != 0 {
        return Err(SyscallError::InvalidArgument);
    }
    // Allocate before validating/copying user memory; the pinned slice then
    // remains stable even if another thread changes the mapping.
    let mut module = vec![0u8; module_len as usize];
    let slice = UserSliceRead::new(module_ptr, module_len as usize)?;
    if slice.copy_to(&mut module) != module_len as usize {
        return Err(SyscallError::Fault);
    }
    vm::load_module(world, &caps, gpa, &module).map_err(map_vm_error)?;
    Ok(0)
}

/// SYS_VMM_SET_CMDLINE (592): stores the guest kernel command line.
///
/// At most [`VMM_CMDLINE_MAX`] bytes are accepted; the command line is
/// NUL-padded and not NUL-terminated. Returns the stored length, which is also
/// what `SYS_VMM_BOOT_PARAMS` publishes to the guest.
pub fn sys_vmm_set_cmdline(
    vmm_handle: u64,
    cmdline_ptr: u64,
    cmdline_len: u64,
) -> Result<u64, SyscallError> {
    let required = CapPermissions {
        write: true,
        ..CapPermissions::none()
    };
    let world = vmm_world(vmm_handle, required)?;
    if cmdline_len > VMM_CMDLINE_MAX as u64 {
        return Err(SyscallError::InvalidArgument);
    }
    let mut cmdline = vec![0u8; cmdline_len as usize];
    if cmdline_len != 0 {
        let slice = UserSliceRead::new(cmdline_ptr, cmdline_len as usize)?;
        if slice.copy_to(&mut cmdline) != cmdline_len as usize {
            return Err(SyscallError::Fault);
        }
    }
    let stored = vm::set_cmdline(world, &cmdline).map_err(map_vm_error)?;
    Ok(stored as u64)
}

/// SYS_VMM_LOAD_DISK (593): replaces a world's block-device image.
///
/// `arg1` = VMM capability handle (write permission required),
/// `arg2` = user pointer to the image bytes,
/// `arg3` = image length: non-zero, a multiple of
/// [`VMM_DISK_SECTOR_SIZE`], at most [`VMM_DISK_MAX_BYTES`].
///
/// The bytes are copied into a bounded kernel buffer, then
/// [`vm::load_disk`] replaces the device content: image first, zero-fill after
/// it, grow-only (never shrink), and at least
/// [`strat9_abi::vmm::VMM_DISK_DEFAULT_BYTES`] of capacity. Intended to be
/// called before the guest boots; when the device grows its virtio transport
/// state is reset (the read-only mode is preserved). Returns 0.
pub fn sys_vmm_load_disk(
    vmm_handle: u64,
    image_ptr: u64,
    image_len: u64,
) -> Result<u64, SyscallError> {
    let required = CapPermissions {
        write: true,
        ..CapPermissions::none()
    };
    let world = vmm_world(vmm_handle, required)?;
    if image_len == 0 || image_len % VMM_DISK_SECTOR_SIZE != 0 || image_len > VMM_DISK_MAX_BYTES {
        return Err(SyscallError::InvalidArgument);
    }
    // Bounded by VMM_DISK_MAX_BYTES (16 MiB) by the check above.
    let mut image = vec![0u8; image_len as usize];
    let slice = UserSliceRead::new(image_ptr, image.as_slice().len())?;
    if slice.copy_to(&mut image) != image.len() {
        return Err(SyscallError::Fault);
    }
    vm::load_disk(world, &image).map_err(map_disk_error)?;
    Ok(0)
}

/// SYS_VMM_DISK_BEGIN (608): resets a world disk to `total_bytes` (zeroed).
///
/// `arg1` = VMM capability handle (write permission required),
/// `arg2` = total capacity in bytes: non-zero, a multiple of
/// [`VMM_DISK_SECTOR_SIZE`], at most
/// [`strat9_abi::vmm::VMM_DISK_MAX_CHUNKED_BYTES`].
///
/// The world must be stopped (`EBUSY` otherwise). The device is replaced only
/// after the fallible allocation succeeds, so a failure preserves the old
/// disk. Returns 0.
pub fn sys_vmm_disk_begin(vmm_handle: u64, total_bytes: u64) -> Result<u64, SyscallError> {
    let required = CapPermissions {
        write: true,
        ..CapPermissions::none()
    };
    let world = vmm_world(vmm_handle, required)?;
    vm::begin_disk(world, total_bytes).map_err(map_disk_error)?;
    Ok(0)
}

/// SYS_VMM_DISK_WRITE (609): writes one bounded chunk into the world disk.
///
/// `arg1` = VMM capability handle (write permission required),
/// `arg2` = byte offset (sector-aligned),
/// `arg3` = user pointer to the bytes,
/// `arg4` = length in bytes: non-zero, at most [`VMM_DISK_MAX_BYTES`], and the
/// span must fit inside the current disk capacity.
///
/// The world must be stopped (`EBUSY` otherwise). Returns the number of bytes
/// written (`arg4`).
pub fn sys_vmm_disk_write(
    vmm_handle: u64,
    offset: u64,
    buf_ptr: u64,
    len: u64,
) -> Result<u64, SyscallError> {
    let required = CapPermissions {
        write: true,
        ..CapPermissions::none()
    };
    let world = vmm_world(vmm_handle, required)?;
    if buf_ptr == 0
        || len == 0
        || len > VMM_DISK_MAX_BYTES
        || offset % VMM_DISK_SECTOR_SIZE != 0
        || offset.checked_add(len).is_none()
    {
        return Err(SyscallError::InvalidArgument);
    }
    let len = len as usize;
    // Bounded by VMM_DISK_MAX_BYTES (16 MiB) by the checks above.
    let mut buffer = Vec::new();
    buffer
        .try_reserve_exact(len)
        .map_err(|_| SyscallError::OutOfMemory)?;
    buffer.resize(len, 0);
    let slice = UserSliceRead::new(buf_ptr, len)?;
    if slice.copy_to(buffer.as_mut_slice()) != len {
        return Err(SyscallError::Fault);
    }
    vm::write_disk_range(world, offset, &buffer).map_err(map_disk_error)?;
    Ok(len as u64)
}

/// Maps a [`vm::DiskError`] to the syscall ABI.
fn map_disk_error(error: vm::DiskError) -> SyscallError {
    match error {
        vm::DiskError::Unknown => SyscallError::BadHandle,
        vm::DiskError::InvalidLength | vm::DiskError::TooLarge | vm::DiskError::OutOfBounds => {
            SyscallError::InvalidArgument
        }
        vm::DiskError::Busy => SyscallError::Busy,
        vm::DiskError::OutOfMemory => SyscallError::OutOfMemory,
    }
}

/// SYS_VMM_VCPU_LIST (588): enumerates the vCPUs of a world into a caller
/// buffer.
///
/// `handle == 0` lists every world and requires the silo administrator
/// capability; a non-zero handle restricts the listing to that world and
/// requires read access on the VMM capability. The [`VmmVcpuInfo`] entries are
/// built from [`vm::vcpu_snapshots`] before any user copy, so the engine lock
/// is never held while faulting user memory.
///
/// Returns the total number of matching vCPUs. At most `capacity` entries are
/// written, clamped to [`MAX_VCPU_LIST_ENTRIES`]; the buffer range is
/// overflow-checked before any copy. `capacity == 0` is a count query and
/// accepts a null buffer.
pub fn sys_vmm_vcpu_list(
    vmm_handle: u64,
    entries_ptr: u64,
    capacity: u64,
) -> Result<u64, SyscallError> {
    let (worlds, single) = if vmm_handle == 0 {
        require_control()?;
        (vm::list(), false)
    } else {
        let required = CapPermissions {
            read: true,
            ..CapPermissions::none()
        };
        let world = vmm_world(vmm_handle, required)?;
        let record = vm::get(world).ok_or(SyscallError::NotFound)?;
        (alloc::vec![record], true)
    };

    // Snapshot every vCPU first: the engine lock is released before the user
    // copy, which may fault.
    let mut snapshots: alloc::vec::Vec<(u64, vm::VcpuSnapshot)> = alloc::vec::Vec::new();
    for record in &worlds {
        let Some(vcpus) = vm::vcpu_snapshots(record.id) else {
            if single {
                return Err(SyscallError::NotFound);
            }
            // The world disappeared between the enumeration and the
            // snapshot: a global listing simply skips it.
            continue;
        };
        for vcpu in vcpus {
            snapshots.push((record.id, vcpu));
        }
    }
    let total = snapshots.len();

    if capacity == 0 {
        // Count query: no buffer required, nothing is written.
        return Ok(total as u64);
    }
    if entries_ptr == 0 {
        return Err(SyscallError::Fault);
    }

    let requested = core::cmp::min(capacity, MAX_VCPU_LIST_ENTRIES as u64) as usize;
    let to_write = core::cmp::min(requested, total);
    let entry_size = core::mem::size_of::<VmmVcpuInfo>();
    let out_len = to_write
        .checked_mul(entry_size)
        .ok_or(SyscallError::InvalidArgument)?;
    let out = UserSliceWrite::new(entries_ptr, out_len)?;

    for (index, (vmm_id, snapshot)) in snapshots.iter().take(to_write).enumerate() {
        let mut flags = 0u32;
        if snapshot.hardware_ready {
            flags |= vcpu_flags::HARDWARE_READY;
        }
        if snapshot.executing {
            flags |= vcpu_flags::EXECUTING;
        }
        if snapshot.pending_nmi {
            flags |= vcpu_flags::PENDING_NMI;
        }
        let entry = VmmVcpuInfo {
            abi_version: VMM_ABI_VERSION,
            flags,
            vmm_id: *vmm_id,
            vcpu_id: snapshot.id,
            apic_id: snapshot.apic_id,
            reserved: 0,
        };
        write_struct_to(&out, index * entry_size, &entry)?;
    }

    Ok(total as u64)
}

/// SYS_VMM_VCPU_REGS (589): reads a vCPU's live register block.
///
/// Shares the handle/capability path and the copy helper of
/// [`sys_vmm_get_regs`] (564) instead of duplicating them; the distinct call
/// number keeps the vCPU introspection pair (`VCPU_LIST` / `VCPU_REGS`)
/// append-only.
pub fn sys_vmm_vcpu_regs(vcpu_handle: u64, regs_ptr: u64) -> Result<u64, SyscallError> {
    sys_vmm_get_regs(vcpu_handle, regs_ptr)
}

/// SYS_VMM_INFO (569): snapshot of a world, or global summary if `vmm_id = 0`.
pub fn sys_vmm_info(vmm_handle: u64, out_ptr: u64) -> Result<u64, SyscallError> {
    let mut info = VmmInfo {
        abi_version: strat9_abi::vmm::VMM_ABI_VERSION,
        ..VmmInfo::default()
    };
    let vmm_id = if vmm_handle == 0 {
        require_control()?;
        0
    } else {
        let required = CapPermissions {
            read: true,
            ..CapPermissions::none()
        };
        vmm_world(vmm_handle, required)?
    };
    let out = UserSliceWrite::new(out_ptr, core::mem::size_of::<VmmInfo>())?;
    if vmm_id == 0 {
        // Global engine summary.
        info.state = if s9vm::detected() {
            state::RUNNING
        } else {
            state::STOPPED
        };
        info.vmm_id = 0;
        // The global summary aggregates every world: the vCPU count is the
        // number of vCPUs currently registered, not the number of worlds.
        let mut vcpus = 0u64;
        let mut pages = 0u64;
        for record in vm::list() {
            vcpus = vcpus.saturating_add(u64::from(record.vcpu_count));
            pages = pages.saturating_add(record.mapped_pages);
        }
        info.vcpu_count = vcpus.min(u64::from(u32::MAX)) as u32;
        info.mapped_pages = pages;
        let name = b"s9vm";
        info.name[..name.len()].copy_from_slice(name);
    } else {
        let record = vm::get(vmm_id).ok_or(SyscallError::NotFound)?;
        info.state = record.state;
        info.vmm_id = record.id;
        info.silo_id = record.silo_id;
        info.vcpu_count = record.vcpu_count;
        info.mapped_pages = record.mapped_pages;
        let length = record.name_slice().len();
        info.name[..length].copy_from_slice(record.name_slice());
    }
    write_struct_to(&out, 0, &info)?;
    Ok(0)
}

/// Builds a vector of worlds for the shell command (diagnostic).
pub fn list_worlds() -> alloc::vec::Vec<vm::WorldRecord> {
    drain_pending_destruction();
    vm::list()
}

/// Builds a `VmmInfo` for a world (diagnostic, without user copy).
pub fn world_info(vmm_id: u64) -> Option<VmmInfo> {
    drain_pending_destruction();
    let record = vm::get(vmm_id)?;
    let mut info = VmmInfo {
        abi_version: strat9_abi::vmm::VMM_ABI_VERSION,
        state: record.state,
        vmm_id: record.id,
        silo_id: record.silo_id,
        vcpu_count: record.vcpu_count,
        mapped_pages: record.mapped_pages,
        ..VmmInfo::default()
    };
    let length = record.name_slice().len();
    info.name[..length].copy_from_slice(record.name_slice());
    Some(info)
}

/// Marks a world as running (used by the selftest and the shell). Returns
/// `false` if the world is unknown.
pub fn mark_running(vmm_id: u64) -> bool {
    drain_pending_destruction();
    vm::set_state(vmm_id, state::RUNNING)
}

/// Marks a world as stopped.
pub fn mark_stopped(vmm_id: u64) -> bool {
    drain_pending_destruction();
    vm::set_state(vmm_id, state::STOPPED)
}
/// Converts an ABI CPU description into the engine model.
///
/// Reserved words must be zero and the ABI version must match. Everything else
/// is a tuning field: a zero value means "keep the engine default", so a caller
/// can change only the masks or topology it cares about. Leaf ranges are
/// bounded by the leaves the replay actually implements, and an out-of-range
/// value is rejected rather than clamped so a caller never believes it hid a
/// leaf that is in fact still answered.
fn cpuid_policy_from_abi(request: &VmmCpuidPolicy) -> Result<CpuidPolicy, SyscallError> {
    if request.flags != 0 || request.reserved != 0 {
        return Err(SyscallError::InvalidArgument);
    }
    if request.max_basic_leaf > cpuid::MAX_BASIC_LEAF {
        return Err(SyscallError::InvalidArgument);
    }
    if request.max_extended_leaf != 0
        && (request.max_extended_leaf < cpuid::LEAF_EXTENDED_FEATURES
            || request.max_extended_leaf > cpuid::MAX_EXTENDED_LEAF)
    {
        return Err(SyscallError::InvalidArgument);
    }
    if request.family > 0xFF
        || request.model > 0xFF
        || request.stepping > 0xFF
        || request.cores > 0xFF
        || request.threads > 0xFF
    {
        return Err(SyscallError::InvalidArgument);
    }
    let defaults = CpuidPolicy::new();
    Ok(CpuidPolicy {
        max_basic_leaf: defaulted(request.max_basic_leaf, defaults.max_basic_leaf),
        max_extended_leaf: defaulted(request.max_extended_leaf, defaults.max_extended_leaf),
        family: defaulted(request.family, defaults.family),
        model: defaulted(request.model, defaults.model),
        stepping: defaulted(request.stepping, defaults.stepping),
        cores: defaulted(request.cores, defaults.cores),
        threads: defaulted(request.threads, defaults.threads),
        leaf1_ecx: defaulted(request.leaf1_ecx, defaults.leaf1_ecx),
        leaf1_edx: defaulted(request.leaf1_edx, defaults.leaf1_edx),
        extended1_ecx: defaulted(request.extended1_ecx, defaults.extended1_ecx),
        extended1_edx: defaulted(request.extended1_edx, defaults.extended1_edx),
        // TSC leaves are not part of the ABI policy yet: a world publishes the
        // host frequency through the engine defaults. See the report of the
        // s9vm guest time-keeping task for the optional ABI extension.
        tsc_ratio_denominator: defaults.tsc_ratio_denominator,
        tsc_ratio_numerator: defaults.tsc_ratio_numerator,
        crystal_hz: defaults.crystal_hz,
        base_mhz: defaults.base_mhz,
        leaf7_ebx: defaults.leaf7_ebx,
        xstate_size: defaults.xstate_size,
        invariant_tsc: defaults.invariant_tsc,
        vendor: defaults.vendor,
    })
}

/// A zero ABI field means "keep the engine default".
fn defaulted(value: u32, default: u32) -> u32 {
    if value == 0 {
        default
    } else {
        value
    }
}

/// SYS_VMM_SNAPSHOT_EXPORT (594): exports a stopped world's snapshot.
pub fn sys_vmm_snapshot_export(
    vmm_handle: u64,
    buf_ptr: u64,
    len: u64,
) -> Result<u64, SyscallError> {
    let required = CapPermissions {
        read: true,
        ..CapPermissions::none()
    };
    let world = vmm_world(vmm_handle, required)?;
    let bytes = vm::export_snapshot(world).map_err(|error| match error {
        vm::SnapshotExportError::Unknown => SyscallError::NotFound,
        vm::SnapshotExportError::NotStopped => SyscallError::Busy,
        vm::SnapshotExportError::TooLarge => SyscallError::Range,
        vm::SnapshotExportError::InvalidState => SyscallError::InvalidArgument,
    })?;
    let needed = bytes.len() as u64;
    if buf_ptr == 0 || len == 0 {
        return Ok(needed);
    }
    if len > VMM_SNAPSHOT_MAX_BYTES {
        return Err(SyscallError::InvalidArgument);
    }
    if len < needed {
        return Err(SyscallError::Range);
    }
    let out = UserSliceWrite::new(buf_ptr, needed as usize)?;
    if out.copy_from(&bytes) != needed as usize {
        return Err(SyscallError::Fault);
    }
    Ok(needed)
}

/// SYS_VMM_SNAPSHOT_IMPORT (595): restores a snapshot into a stopped world.
pub fn sys_vmm_snapshot_import(
    vmm_handle: u64,
    buf_ptr: u64,
    len: u64,
) -> Result<u64, SyscallError> {
    let required = CapPermissions {
        write: true,
        ..CapPermissions::none()
    };
    let world = vmm_world(vmm_handle, required)?;
    if buf_ptr == 0 || len < 32 || len > VMM_SNAPSHOT_MAX_BYTES {
        return Err(SyscallError::InvalidArgument);
    }
    let mut bytes = alloc::vec![0u8; len as usize];
    let input = UserSliceRead::new(buf_ptr, len as usize)?;
    if input.copy_to(&mut bytes) != len as usize {
        return Err(SyscallError::Fault);
    }
    let vcpus = vm::restore_snapshot(world, &bytes).map_err(|error| match error {
        vm::SnapshotRestoreError::Decode(_) => SyscallError::InvalidArgument,
        vm::SnapshotRestoreError::UnknownWorld => SyscallError::NotFound,
        vm::SnapshotRestoreError::NotStopped => SyscallError::Busy,
        vm::SnapshotRestoreError::LayoutMismatch => SyscallError::InvalidArgument,
    })?;
    Ok(u64::from(vcpus))
}

/// SYS_VMM_POST_INTERRUPT (596): posts an interrupt through APICv.
pub fn sys_vmm_post_interrupt(vcpu_handle: u64, vector: u64) -> Result<u64, SyscallError> {
    let required = CapPermissions {
        write: true,
        ..CapPermissions::none()
    };
    let vcpu = vcpu_target(vcpu_handle, required)?;
    if vector == 0 || vector >= 0xFF {
        return Err(SyscallError::InvalidArgument);
    }
    let delivered = vm::post_interrupt(vcpu, vector as u8).ok_or(SyscallError::NotFound)?;
    Ok(u64::from(delivered))
}

/// SYS_VMM_SET_APICV_HW (599): enables/disables opt-in hardware APICv.
pub fn sys_vmm_set_apicv_hw(vcpu_handle: u64, enable: u64) -> Result<u64, SyscallError> {
    let required = CapPermissions {
        write: true,
        ..CapPermissions::none()
    };
    let vcpu = vcpu_target(vcpu_handle, required)?;
    match vm::set_apicv_hw(vcpu, enable != 0) {
        Some(true) => Ok(0),
        Some(false) => Err(SyscallError::NotSupported),
        None => Err(SyscallError::NotFound),
    }
}

/// SYS_VMM_SET_VCPU_TSC_OFFSET (604): sets the per-vCPU TSC offset.
pub fn sys_vmm_set_vcpu_tsc_offset(vcpu_handle: u64, offset: u64) -> Result<u64, SyscallError> {
    let required = CapPermissions {
        write: true,
        ..CapPermissions::none()
    };
    let vcpu = vcpu_target(vcpu_handle, required)?;
    if !vm::set_vcpu_tsc_offset(vcpu, offset) {
        return Err(SyscallError::NotFound);
    }
    Ok(0)
}

/// SYS_VMM_APICV_INFO (597): reads the APICv diagnostics of a vCPU.
pub fn sys_vmm_apicv_info(vcpu_handle: u64, out_ptr: u64) -> Result<u64, SyscallError> {
    let required = CapPermissions {
        read: true,
        ..CapPermissions::none()
    };
    let vcpu = vcpu_target(vcpu_handle, required)?;
    let (flags, notification_vector, pending_vectors, delivered_vectors) =
        vm::apicv_info(vcpu).ok_or(SyscallError::NotFound)?;
    let info = VmmApicvInfo {
        abi_version: VMM_ABI_VERSION,
        flags,
        notification_vector,
        pending_vectors,
        delivered_vectors,
        reserved: 0,
    };
    let out = UserSliceWrite::new(out_ptr, core::mem::size_of::<VmmApicvInfo>())?;
    write_struct_to(&out, 0, &info)?;
    Ok(0)
}

/// Rights of a migration session capability: read/write, never delegable.
const MIGRATION_OWNER: CapPermissions = CapPermissions {
read: true,
write: true,
execute: false,
grant: false,
revoke: true,
};

fn migration_session(handle: u64, required: CapPermissions) -> Result<u64, SyscallError> {
drain_pending_destruction();
resolve_handle(handle, ResourceType::VmmMigration, required)
}

fn map_migration_error(error: vm::MigrationControlError) -> SyscallError {
match error {
vm::MigrationControlError::Unknown => SyscallError::NotFound,
vm::MigrationControlError::Busy => SyscallError::Busy,
vm::MigrationControlError::InvalidArgument => SyscallError::InvalidArgument,
vm::MigrationControlError::InvalidState => SyscallError::Again,
vm::MigrationControlError::Unsupported => SyscallError::NotSupported,
vm::MigrationControlError::Timeout => SyscallError::TimedOut,
vm::MigrationControlError::Restore => SyscallError::IoError,
}
}

/// SYS_VMM_MIG_OPEN (617): opens a cold local migration session.
pub fn sys_vmm_mig_open(vmm_handle: u64, direction: u64) -> Result<u64, SyscallError> {
let required = CapPermissions {
write: true,
..CapPermissions::none()
};
let world = vmm_world(vmm_handle, required)?;
let direction = u32::try_from(direction).map_err(|_| SyscallError::InvalidArgument)?;
let session = vm::migration_open(world, direction).map_err(map_migration_error)?;
match install_handle(ResourceType::VmmMigration, session, MIGRATION_OWNER) {
Ok(handle) => Ok(handle),
Err(error) => {
let abort = VmmMigrationCtl {
abi_version: strat9_abi::vmm::VMM_MIGRATION_VERSION,
command: migration_ctl::ABORT,
arg: 0,
};
let _ = vm::migration_ctl(session, &abort);
Err(error)
}
}
}

/// SYS_VMM_MIG_CTL (618): advances or aborts a migration session.
pub fn sys_vmm_mig_ctl(mig_handle: u64, req_ptr: u64) -> Result<u64, SyscallError> {
let required = CapPermissions {
write: true,
..CapPermissions::none()
};
let session = migration_session(mig_handle, required)?;
let request: VmmMigrationCtl = read_struct(req_ptr)?;
vm::migration_ctl(session, &request).map_err(map_migration_error)?;
Ok(0)
}

/// SYS_VMM_MIG_READ (619): reads the next source stream chunk.
pub fn sys_vmm_mig_read(mig_handle: u64, buf_ptr: u64, len: u64) -> Result<u64, SyscallError> {
let required = CapPermissions {
read: true,
..CapPermissions::none()
};
let session = migration_session(mig_handle, required)?;
if buf_ptr == 0 {
return Err(SyscallError::Fault);
}
if len == 0 || len > VMM_MIGRATION_MAX_CHUNK {
return Err(SyscallError::InvalidArgument);
}
let out = UserSliceWrite::new(buf_ptr, len as usize)?;
let mut buffer = alloc::vec![0u8; len as usize];
let count = vm::migration_read(session, &mut buffer).map_err(map_migration_error)?;
if count == 0 {
return Ok(0);
}
if out.copy_from(&buffer[..count]) != count {
return Err(SyscallError::Fault);
}
vm::migration_read_commit(session, count).map_err(map_migration_error)?;
Ok(count as u64)
}

/// SYS_VMM_MIG_WRITE (620): appends a chunk to the target stream.
pub fn sys_vmm_mig_write(mig_handle: u64, buf_ptr: u64, len: u64) -> Result<u64, SyscallError> {
let required = CapPermissions {
write: true,
..CapPermissions::none()
};
let session = migration_session(mig_handle, required)?;
if buf_ptr == 0 {
return Err(SyscallError::Fault);
}
if len == 0 || len > VMM_MIGRATION_MAX_CHUNK {
return Err(SyscallError::InvalidArgument);
}
let input = UserSliceRead::new(buf_ptr, len as usize)?;
let mut buffer = alloc::vec![0u8; len as usize];
if input.copy_to(&mut buffer) != len as usize {
return Err(SyscallError::Fault);
}
vm::migration_write(session, &buffer).map_err(map_migration_error)?;
Ok(0)
}

/// SYS_VMM_MIG_STATUS (621): reads the status of a migration session.
pub fn sys_vmm_mig_status(mig_handle: u64, out_ptr: u64) -> Result<u64, SyscallError> {
let required = CapPermissions {
read: true,
..CapPermissions::none()
};
let session = migration_session(mig_handle, required)?;
let out = UserSliceWrite::new(
out_ptr,
core::mem::size_of::<strat9_abi::vmm::VmmMigrationStatus>(),
)?;
let status = vm::migration_status(session).map_err(map_migration_error)?;
write_struct_to(&out, 0, &status)?;
Ok(0)
}

fn map_vm_error(error: VmError) -> SyscallError {
    match error {
        VmError::Unknown => SyscallError::NotFound,
        VmError::Map(MapError::InvalidRange) => SyscallError::InvalidArgument,
        VmError::Map(MapError::Overlap) => SyscallError::InvalidArgument,
        VmError::Map(MapError::QuotaExceeded) => SyscallError::OutOfMemory,
        VmError::Map(MapError::TooManyRegions) => SyscallError::OutOfMemory,
        VmError::Map(MapError::NotMapped) => SyscallError::NotFound,
        VmError::OutOfMemory => SyscallError::OutOfMemory,
        VmError::Translation(_) => SyscallError::NotSupported,
        VmError::Busy => SyscallError::Busy,
    }
}
fn map_vcpu_error(error: vm::VcpuRegistryError) -> SyscallError {
    match error {
        vm::VcpuRegistryError::WorldUnknown => SyscallError::NotFound,
        vm::VcpuRegistryError::Unknown => SyscallError::NotFound,
        vm::VcpuRegistryError::Limit => SyscallError::OutOfMemory,
        vm::VcpuRegistryError::BadAbiVersion => SyscallError::InvalidArgument,
        vm::VcpuRegistryError::InvalidApicId | vm::VcpuRegistryError::DuplicateApicId => {
            SyscallError::InvalidArgument
        }
        vm::VcpuRegistryError::Thread => SyscallError::OutOfMemory,
        vm::VcpuRegistryError::Busy => SyscallError::Busy,
    }
}
fn map_run_error(error: vm::RunError) -> SyscallError {
    match error {
        vm::RunError::UnknownVcpu => SyscallError::NotFound,
        vm::RunError::NoMemory => SyscallError::Again,
        vm::RunError::InvalidGuestState => SyscallError::InvalidArgument,
        vm::RunError::HardwareNotReady => SyscallError::NotSupported,
        vm::RunError::Hardware(_) => SyscallError::IoError,
        vm::RunError::ExitStorm => SyscallError::Again,
        vm::RunError::Busy => SyscallError::Again,
        vm::RunError::Paused => SyscallError::Again,
        // The vCPU task did not finish within the `RUN` budget: report the
        // timeout (ETIMEDOUT) instead of retrying forever.
        vm::RunError::Timeout => SyscallError::TimedOut,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_struct_to_reports_short_copy() {
        let out = UserSliceWrite::new(0, 0).unwrap();
        assert_eq!(write_struct_to(&out, 0, &1u64), Err(SyscallError::Fault));
    }
}
