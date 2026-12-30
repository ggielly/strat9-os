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

//! Capability-based Security System
//!
//! See also: [Architecture Overview](https://strat9-os.org/strat9-os-docs/architecture.html)
//! for the security model and data flow diagrams.
//!
//! Implements a capability-based security model for Strat9-OS.
//! All kernel resources are accessed through unforgeable tokens (capabilities).

use crate::{
    ipc::{self, MultiHandleResource},
    process::TaskId,
    sync::SpinLock,
    vfs,
};
use alloc::{collections::BTreeMap, vec::Vec};
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

/// Unique identifier for a capability
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CapId(u64);

/// Key for per-resource refcounting: (resource_type, resource_ptr)
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct ResourceKey(ResourceType, usize);

impl CapId {
    /// Generate a new unique capability ID
    pub fn new() -> Self {
        static NEXT_ID: AtomicU64 = AtomicU64::new(0);
        CapId(NEXT_ID.fetch_add(1, Ordering::Relaxed))
    }

    /// Convert a raw u64 into a CapId (used for syscall handles).
    pub fn from_raw(raw: u64) -> Self {
        CapId(raw)
    }

    /// Get the raw u64 value (for syscall return values).
    pub fn as_u64(self) -> u64 {
        self.0
    }
}

/// Types of kernel resources that can be accessed via capabilities
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ResourceType {
    MemoryRegion,
    IoPortRange,
    InterruptLine,
    IpcPort,
    /// A typed MPMC sync-channel (SyncChan), accessed via SYS_CHAN_* syscalls.
    Channel,
    /// Shared-memory ring buffer for bulk IPC (SYS_IPC_RING_*).
    SharedRing,
    /// POSIX-like counting semaphore (SYS_SEM_*).
    Semaphore,
    Device,
    AddressSpace,
    Silo,
    Module,
    File,
    Nic,
    FileSystem,
    Console,
    Keyboard,
    Volume,
    Namespace,
    /// IPC transport endpoint (N1/N2/N3).
    IpcTransport,
    /// An IOMMU domain delegated to a driver (SYS_IOMMU_*).
    IommuDomain,
    /// A DMA buffer mapped into an IOMMU domain.
    DmaBuffer,
    /// A remapped interrupt cookie (MSI / MSI-X with IR).
    IrqCookie,
    /// A virtual world managed by s9vm (`SYS_VMM_*`).
    Vmm,
    /// A virtual CPU belonging to a virtual world.
    Vcpu,
    /// One migration session bound to a world and direction (SYS_VMM_MIG_*).
    VmmMigration,
}

/// Permissions associated with a capability
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapPermissions {
    pub read: bool,
    pub write: bool,
    pub execute: bool,
    /// Allow granting this capability to other processes
    pub grant: bool,
    /// Allow revoking this capability
    pub revoke: bool,
}

impl CapPermissions {
    /// Create permissions with all rights disabled
    pub const fn none() -> Self {
        CapPermissions {
            read: false,
            write: false,
            execute: false,
            grant: false,
            revoke: false,
        }
    }

    /// Create permissions with read and write rights
    pub const fn read_write() -> Self {
        CapPermissions {
            read: true,
            write: true,
            execute: false,
            grant: false,
            revoke: false,
        }
    }

    /// Create permissions with all rights enabled
    pub const fn all() -> Self {
        CapPermissions {
            read: true,
            write: true,
            execute: true,
            grant: true,
            revoke: true,
        }
    }

    /// True when every right in `self` is also present in `other`.
    pub const fn is_subset_of(&self, other: &Self) -> bool {
        (!self.read || other.read)
            && (!self.write || other.write)
            && (!self.execute || other.execute)
            && (!self.grant || other.grant)
            && (!self.revoke || other.revoke)
    }

    /// Rights present in both `self` and `other` (per-field AND).
    pub const fn intersection(&self, other: &Self) -> Self {
        CapPermissions {
            read: self.read && other.read,
            write: self.write && other.write,
            execute: self.execute && other.execute,
            grant: self.grant && other.grant,
            revoke: self.revoke && other.revoke,
        }
    }

    /// True when no right is enabled.
    pub const fn is_none(&self) -> bool {
        !self.read && !self.write && !self.execute && !self.grant && !self.revoke
    }
}

/// DMA rights carried by an IOMMU-related capability.
///
/// These are deliberately separate from [`CapPermissions`]: `read`/`write` on
/// a capability describe what the *holder* may do to the resource, while
/// `DmaRights` describe what a *device* may do through a mapping.  Overloading
/// the two made it too easy to grant device write access by accident.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DmaRights {
    /// Create new mappings.
    pub map: bool,
    /// Remove existing mappings.
    pub unmap: bool,
    /// Device may read memory through the mapping.
    pub read: bool,
    /// Device may write memory through the mapping.
    pub write: bool,
    /// May attach interrupt cookies to the domain.
    pub irq: bool,
}

impl DmaRights {
    /// No DMA right at all.
    pub const fn none() -> Self {
        DmaRights {
            map: false,
            unmap: false,
            read: false,
            write: false,
            irq: false,
        }
    }

    /// Map/unmap, read-only device access.
    pub const fn map_read() -> Self {
        DmaRights {
            map: true,
            unmap: true,
            read: true,
            write: false,
            irq: false,
        }
    }

    /// Full DMA control, including interrupt cookies.
    pub const fn all() -> Self {
        DmaRights {
            map: true,
            unmap: true,
            read: true,
            write: true,
            irq: true,
        }
    }

    /// True when every right in `required` is present.
    pub const fn contains(self, required: DmaRights) -> bool {
        (!required.map || self.map)
            && (!required.unmap || self.unmap)
            && (!required.read || self.read)
            && (!required.write || self.write)
            && (!required.irq || self.irq)
    }
}

/// A capability token that grants access to a kernel resource
#[derive(Debug, Clone)]
pub struct Capability {
    /// Unique identifier for this capability
    pub id: CapId,
    /// Type of resource this capability grants access to
    pub resource_type: ResourceType,
    /// Permissions associated with this capability
    pub permissions: CapPermissions,
    /// Reference to the actual resource (opaque to prevent direct access)
    pub resource: usize, // Actually a pointer to the resource, cast to usize
    /// Opaque badge injected by the kernel at send time.
    ///
    /// For channel capabilities this is the identity presented to receivers
    /// in `IpcMessage::sender`.  The sender cannot forge it: the kernel
    /// overwrites `sender` with `cap.badge` on every `SYS_CHAN_SEND`.
    ///
    /// Defaults to `id.as_u64()`.  When a capability is granted (delegated)
    /// via `SYS_CHAN_GRANT`, the granter may supply a custom badge so the
    /// receiver can distinguish individual clients without learning their
    /// global task IDs.
    pub badge: u64,
    /// Device-side DMA rights (IOMMU capabilities only).
    ///
    /// Always [`DmaRights::none`] for capabilities that do not describe a DMA
    /// domain or buffer.
    pub dma: DmaRights,
}

/// Table of capabilities for a process.
///
/// All access goes through `&self`; the map is protected by an internal
/// spinlock so that multi-threaded processes can share the table safely.
pub struct CapabilityTable {
    /// Mapping from capability ID to capability
    capabilities: SpinLock<BTreeMap<CapId, Capability>>,
}

impl Clone for CapabilityTable {
    /// Clone a capability table for `fork`.
    ///
    /// Each copied capability gets a fresh [`CapId`] and is registered in the
    /// global manager, so the child's copies hold their own resource
    /// references. Sharing the parent's `CapId` would make the child's close
    /// revoke the parent's global entry and drop multi-handle resources
    /// (channels, semaphores, rings, ports) while the parent still uses them.
    fn clone(&self) -> Self {
        // Do not hold the table lock across manager/registry calls: the rest
        // of the table code keeps the same lock order.
        let source: Vec<Capability> = self.capabilities.lock().values().cloned().collect();
        let mut copied = BTreeMap::new();
        let manager = get_capability_manager();
        for capability in source {
            let mut duplicate = capability;
            duplicate.id = CapId::new();
            if duplicate.resource_type == ResourceType::MemoryRegion {
                if let Err(error) = crate::memory::memory_region_registry()
                    .retain_handle(duplicate.resource as u64, duplicate.id)
                {
                    log::warn!(
                        "[cap] fork: failed to retain memory region {:#x} for new cap {}: {:?}",
                        duplicate.resource,
                        duplicate.id.as_u64(),
                        error
                    );
                    continue;
                }
            }
            manager.register_capability(duplicate.clone());
            copied.insert(duplicate.id, duplicate);
        }
        Self {
            capabilities: SpinLock::new(copied),
        }
    }
}

impl CapabilityTable {
    /// Create a new empty capability table
    pub fn new() -> Self {
        CapabilityTable {
            capabilities: SpinLock::new(BTreeMap::new()),
        }
    }

    /// Insert a capability into the table
    pub fn insert(&self, cap: Capability) -> CapId {
        let id = cap.id;
        // The global manager never calls back into a capability table, so it
        // is safe to register before taking the table lock; the table lock is
        // never held across a manager call.
        get_capability_manager().register_capability(cap.clone());
        self.capabilities.lock().insert(id, cap);
        id
    }

    /// Remove a capability from the table
    pub fn remove(&self, id: CapId) -> Option<Capability> {
        let removed = self.capabilities.lock().remove(&id);
        if removed.is_some() {
            let _ = get_capability_manager().revoke_capability(id);
        }
        removed
    }

    /// Remove every capability for one of `resources` from this table.
    ///
    /// The global registry and resource counters are updated, but object-side
    /// release hooks are deliberately not run. This is used when the kernel has
    /// already destroyed the objects (for example every vCPU of a destroyed
    /// world) and only needs to invalidate the caller's handles.
    pub fn remove_resources(
        &self,
        resource_type: ResourceType,
        resources: &[u64],
    ) -> Vec<Capability> {
        let mut removed = Vec::with_capacity(resources.len());
        {
            let mut capabilities = self.capabilities.lock();
            capabilities.retain(|_, capability| {
                if capability.resource_type == resource_type
                    && resources.contains(&(capability.resource as u64))
                {
                    removed.push(capability.clone());
                    false
                } else {
                    true
                }
            });
        }
        for capability in &removed {
            let _ = get_capability_manager().revoke_capability(capability.id);
        }
        removed
    }

    /// Get an owned copy of a capability (no permission check).
    pub fn get(&self, id: CapId) -> Option<Capability> {
        self.capabilities.lock().get(&id).cloned()
    }

    /// Revoke all capabilities in this table and clear it.
    /// Does not allocate memory.
    pub fn revoke_all(&self) {
        let capabilities = self.take_all();
        // Release after the table lock is dropped: `release_capability`
        // takes the global manager lock and may destroy resources.
        for capability in &capabilities {
            release_capability(capability, None);
        }
    }

    /// Removes and returns every capability in this table.
    pub fn take_all(&self) -> Vec<Capability> {
        core::mem::take(&mut *self.capabilities.lock())
            .into_values()
            .collect()
    }

    /// Replace the contents of this table with `other`'s.
    ///
    /// Used to publish a prepared table without writing the whole object
    /// through a raw pointer.
    pub fn replace(&self, mut other: CapabilityTable) {
        let replacement = core::mem::take(other.capabilities.get_mut());
        *self.capabilities.lock() = replacement;
    }

    /// Check whether any capability of the given resource type has required permissions.
    pub fn has_resource_type_with_permissions(
        &self,
        resource_type: ResourceType,
        required: CapPermissions,
    ) -> bool {
        self.capabilities.lock().values().any(|cap| {
            cap.resource_type == resource_type
                && (!required.read || cap.permissions.read)
                && (!required.write || cap.permissions.write)
                && (!required.execute || cap.permissions.execute)
                && (!required.grant || cap.permissions.grant)
                && (!required.revoke || cap.permissions.revoke)
        })
    }

    /// Check whether a specific resource has required permissions.
    pub fn has_resource_with_permissions(
        &self,
        resource_type: ResourceType,
        resource: usize,
        required: CapPermissions,
    ) -> bool {
        self.capabilities.lock().values().any(|cap| {
            cap.resource_type == resource_type
                && cap.resource == resource
                && (!required.read || cap.permissions.read)
                && (!required.write || cap.permissions.write)
                && (!required.execute || cap.permissions.execute)
                && (!required.grant || cap.permissions.grant)
                && (!required.revoke || cap.permissions.revoke)
        })
    }

    /// Find the first capability of `resource_type` with the required
    /// permissions.  Used by syscalls that operate on a singleton resource
    /// (the default NIC) without forcing userspace to carry a handle in the
    /// legacy ABI.
    pub fn find_by_type_with_permissions(
        &self,
        resource_type: ResourceType,
        required: CapPermissions,
    ) -> Option<Capability> {
        self.capabilities
            .lock()
            .values()
            .find(|cap| {
                cap.resource_type == resource_type
                    && (!required.read || cap.permissions.read)
                    && (!required.write || cap.permissions.write)
                    && (!required.execute || cap.permissions.execute)
                    && (!required.grant || cap.permissions.grant)
                    && (!required.revoke || cap.permissions.revoke)
            })
            .cloned()
    }

    /// Get an owned copy of a capability if it exists and has the required permissions
    pub fn get_with_permissions(&self, id: CapId, required: CapPermissions) -> Option<Capability> {
        self.capabilities
            .lock()
            .get(&id)
            .filter(|cap| {
                // Check if the capability has all required permissions
                (!required.read || cap.permissions.read)
                    && (!required.write || cap.permissions.write)
                    && (!required.execute || cap.permissions.execute)
                    && (!required.grant || cap.permissions.grant)
                    && (!required.revoke || cap.permissions.revoke)
            })
            .cloned()
    }

    /// Duplicate a capability (grant permission required).
    ///
    /// The new capability inherits the same badge as the original.
    /// Use [`duplicate_with_badge`] when delegating to assign a custom badge
    /// that identifies the delegation chain to the receiver.
    pub fn duplicate(&self, id: CapId) -> Option<Capability> {
        let caps = self.capabilities.lock();
        let cap = caps.get(&id)?;
        if !cap.permissions.grant {
            return None;
        }
        Some(Capability {
            id: CapId::new(),
            resource_type: cap.resource_type,
            permissions: cap.permissions,
            resource: cap.resource,
            badge: cap.badge,
            dma: cap.dma,
        })
    }

    /// Duplicate a capability with a custom badge (grant permission required).
    ///
    /// Used by `SYS_CHAN_GRANT` to delegate a channel endpoint while giving
    /// the receiver a badge the receiver can use to distinguish senders.
    /// The `new_badge` value is injected by the kernel : the sender cannot
    /// override it at send time.
    pub fn duplicate_with_badge(&self, id: CapId, new_badge: u64) -> Option<Capability> {
        let caps = self.capabilities.lock();
        let cap = caps.get(&id)?;
        if !cap.permissions.grant {
            return None;
        }
        Some(Capability {
            id: CapId::new(),
            resource_type: cap.resource_type,
            permissions: cap.permissions,
            resource: cap.resource,
            badge: new_badge,
            dma: cap.dma,
        })
    }
}

/// Global capability manager
pub struct CapabilityManager {
    /// All capabilities in the system
    all_capabilities: SpinLock<BTreeMap<CapId, Capability>>,
    /// Per-resource refcounts for O(1) capability counting (no full-table scan).
    ///
    /// Each `register_capability` increments the counter; each `revoke_capability`
    /// decrements it. `resource_capability_count` is O(1) : it reads the atomic
    /// directly instead of scanning `all_capabilities`.  The lock is only held
    /// for the brief insert/remove + atomic update, never for a full-map scan.
    resource_refcounts: SpinLock<BTreeMap<ResourceKey, AtomicUsize>>,
}

impl CapabilityManager {
    /// Create a new capability manager
    pub fn new() -> Self {
        CapabilityManager {
            all_capabilities: SpinLock::new(BTreeMap::new()),
            resource_refcounts: SpinLock::new(BTreeMap::new()),
        }
    }

    /// Build a capability without publishing it or taking a resource reference.
    ///
    /// The caller must pass it to [`CapabilityTable::insert`] (or explicitly
    /// register it) exactly once. This avoids the historical double
    /// registration performed by `create_capability` followed by `insert`.
    pub fn create_unregistered_capability(
        &self,
        resource_type: ResourceType,
        resource: usize,
        permissions: CapPermissions,
    ) -> Capability {
        let id = CapId::new();
        Capability {
            badge: id.as_u64(),
            id,
            resource_type,
            permissions,
            resource,
            dma: DmaRights::none(),
        }
    }

    /// Register a new resource and return a capability to access it.
    pub fn create_capability(
        &self,
        resource_type: ResourceType,
        resource: usize,
        permissions: CapPermissions,
    ) -> Capability {
        let cap = self.create_unregistered_capability(resource_type, resource, permissions);
        self.register_capability(cap.clone());
        cap
    }

    /// Register a resource and grant explicit device-side DMA rights.
    ///
    /// Used by the IOMMU syscalls for `IommuDomain` / `DmaBuffer` handles.
    pub fn create_dma_capability(
        &self,
        resource_type: ResourceType,
        resource: usize,
        permissions: CapPermissions,
        dma: DmaRights,
    ) -> Capability {
        let id = CapId::new();
        let cap = Capability {
            badge: id.as_u64(),
            id,
            resource_type,
            permissions,
            resource,
            dma,
        };
        self.register_capability(cap.clone());
        cap
    }

    /// Register an already-created capability in the global table.
    ///
    /// Idempotent per capability ID: callers that got a capability from
    /// [`create_capability`](Self::create_capability) or
    /// [`create_dma_capability`](Self::create_dma_capability) and then insert
    /// it into a [`CapabilityTable`] (which also registers) must not count the
    /// same capability twice, or the resource would never reach zero.
    pub fn register_capability(&self, cap: Capability) {
        let key = ResourceKey(cap.resource_type, cap.resource);
        let inserted = {
            let mut caps = self.all_capabilities.lock();
            caps.insert(cap.id, cap).is_none()
        };
        if inserted {
            self.increment_resource_refcount_key(&key);
        }
    }

    /// Revoke a capability (removes it from the global table)
    pub fn revoke_capability(&self, id: CapId) -> Option<Capability> {
        let removed = {
            let mut caps = self.all_capabilities.lock();
            caps.remove(&id)
        };
        if let Some(ref cap) = removed {
            let key = ResourceKey(cap.resource_type, cap.resource);
            self.decrement_resource_refcount(&key);
        }
        removed
    }

    /// Count remaining capabilities that still reference the same resource.
    /// O(1) lookup via per-resource refcount : no full-table scan.
    pub fn resource_capability_count(&self, resource_type: ResourceType, resource: usize) -> usize {
        let key = ResourceKey(resource_type, resource);
        self.resource_refcounts
            .lock()
            .get(&key)
            .map(|rc| rc.load(Ordering::Relaxed))
            .unwrap_or(0)
    }

    // -- Internal refcount helpers --

    fn increment_resource_refcount(&self, resource_type: ResourceType, resource: usize) {
        let key = ResourceKey(resource_type, resource);
        self.increment_resource_refcount_key(&key);
    }

    fn increment_resource_refcount_key(&self, key: &ResourceKey) {
        let mut refcounts = self.resource_refcounts.lock();
        let entry = refcounts.entry(*key).or_insert_with(|| AtomicUsize::new(0));
        entry.fetch_add(1, Ordering::Relaxed);
    }

    fn decrement_resource_refcount(&self, key: &ResourceKey) {
        let mut refcounts = self.resource_refcounts.lock();
        // Check and remove under the same lock acquisition to avoid the TOCTOU
        // window where another thread could increment the refcount between the
        // `drop` and the second `lock().remove()`.
        let should_remove = if let Some(rc) = refcounts.get(key) {
            rc.fetch_sub(1, Ordering::Relaxed) == 1
        } else {
            false
        };
        if should_remove {
            refcounts.remove(key);
        }
    }
}

use spin::Once;

static CAPABILITY_MANAGER: Once<CapabilityManager> = Once::new();

/// Get a reference to the global capability manager
pub fn get_capability_manager() -> &'static CapabilityManager {
    CAPABILITY_MANAGER.call_once(CapabilityManager::new)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn intersection_narrows_to_grant_ceiling() {
        let requested = CapPermissions::all();
        let granted = CapPermissions {
            read: true,
            write: false,
            execute: false,
            grant: true,
            revoke: false,
        };
        let narrowed = requested.intersection(&granted);
        assert!(narrowed.read);
        assert!(!narrowed.write);
        assert!(!narrowed.execute);
        assert!(narrowed.grant);
        assert!(!narrowed.revoke);
        assert!(narrowed.is_subset_of(&granted));

        // Rights absent from the request must not be introduced by the ceiling.
        let narrowed = CapPermissions::read_write().intersection(&granted);
        assert!(narrowed.read);
        assert!(!narrowed.grant);
    }

    #[test]
    fn disjoint_permissions_intersect_to_none() {
        let read = CapPermissions {
            read: true,
            ..CapPermissions::none()
        };
        let write = CapPermissions {
            write: true,
            ..CapPermissions::none()
        };
        assert!(read.intersection(&write).is_none());
    }

    #[test]
    fn unregistered_capability_is_counted_once_after_table_insert() {
        let manager = get_capability_manager();
        let resource = usize::MAX;
        let cap = manager.create_unregistered_capability(
            ResourceType::Device,
            resource,
            CapPermissions {
                read: true,
                ..CapPermissions::none()
            },
        );
        assert_eq!(
            manager.resource_capability_count(ResourceType::Device, resource),
            0
        );

        let table = CapabilityTable::new();
        let id = table.insert(cap);
        assert_eq!(
            manager.resource_capability_count(ResourceType::Device, resource),
            1
        );
        assert!(table.remove(id).is_some());
        assert_eq!(
            manager.resource_capability_count(ResourceType::Device, resource),
            0
        );
    }

    #[test]
    fn create_capability_then_table_insert_is_counted_once() {
        let manager = get_capability_manager();
        let resource = usize::MAX - 2;
        let cap = manager.create_capability(
            ResourceType::Device,
            resource,
            CapPermissions {
                read: true,
                ..CapPermissions::none()
            },
        );
        assert_eq!(
            manager.resource_capability_count(ResourceType::Device, resource),
            1
        );
        let table = CapabilityTable::new();
        let id = table.insert(cap);
        assert_eq!(
            manager.resource_capability_count(ResourceType::Device, resource),
            1
        );
        assert!(table.remove(id).is_some());
        assert_eq!(
            manager.resource_capability_count(ResourceType::Device, resource),
            0
        );
    }

    #[test]
    fn cloned_table_uses_fresh_ids_and_holds_own_reference() {
        let manager = get_capability_manager();
        let resource = usize::MAX - 1;
        let table = CapabilityTable::new();
        let cap = manager.create_unregistered_capability(
            ResourceType::Device,
            resource,
            CapPermissions {
                read: true,
                ..CapPermissions::none()
            },
        );
        let parent_id = table.insert(cap);
        let child = table.clone();
        let child_id = child
            .capabilities
            .lock()
            .keys()
            .next()
            .copied()
            .expect("cloned capability");
        assert_ne!(parent_id, child_id);
        assert_eq!(
            manager.resource_capability_count(ResourceType::Device, resource),
            2
        );
        assert!(child.remove(child_id).is_some());
        assert_eq!(
            manager.resource_capability_count(ResourceType::Device, resource),
            1
        );
        assert!(table.remove(parent_id).is_some());
        assert_eq!(
            manager.resource_capability_count(ResourceType::Device, resource),
            0
        );
    }

    #[test]
    fn migration_capability_is_distinct_counted_and_delegable() {
        let manager = get_capability_manager();
        let resource = usize::MAX - 7;
        assert_ne!(ResourceType::VmmMigration, ResourceType::Vmm);
        assert_ne!(ResourceType::VmmMigration, ResourceType::Vcpu);
        let perms = CapPermissions {
            read: true,
            write: true,
            grant: true,
            ..CapPermissions::none()
        };
        assert!(CapPermissions::all().is_subset_of(&perms) == false);
        assert!(perms.is_subset_of(&CapPermissions::all()));
        let cap = manager.create_unregistered_capability(
            ResourceType::VmmMigration,
            resource,
            perms,
        );
        assert_eq!(
            manager.resource_capability_count(ResourceType::VmmMigration, resource),
            0
        );
        manager.register_capability(cap.clone());
        assert_eq!(
            manager.resource_capability_count(ResourceType::VmmMigration, resource),
            1
        );
        // Delegation keeps the same resource/session and increments the count.
        let delegated = manager.create_unregistered_capability(
            ResourceType::VmmMigration,
            resource,
            CapPermissions {
                read: true,
                write: false,
                ..CapPermissions::none()
            },
        );
        manager.register_capability(delegated.clone());
        assert_eq!(
            manager.resource_capability_count(ResourceType::VmmMigration, resource),
            2
        );
        let _ = manager.revoke_capability(delegated.id);
        let _ = manager.revoke_capability(cap.id);
        assert_eq!(
            manager.resource_capability_count(ResourceType::VmmMigration, resource),
            0
        );
    }
}

/// Releases a capability and cleans up the underlying resource.
pub fn release_capability(cap: &Capability, owner_task: Option<TaskId>) {
    let _ = get_capability_manager().revoke_capability(cap.id);
    let remaining_caps =
        get_capability_manager().resource_capability_count(cap.resource_type, cap.resource);

    // World/vCPU teardown may wait for kernel tasks and must never run while
    // process cleanup holds the scheduler lock. Queue the last-reference
    // destruction for a safe VMM entry point instead.
    if remaining_caps == 0 {
        match cap.resource_type {
            #[cfg(target_arch = "x86_64")]
            ResourceType::Vmm | ResourceType::Vcpu => {
                crate::syscall::vmm::defer_resource_destroy(cap.resource_type, cap.resource as u64);
            }
            _ => {}
        }
    }

    let shared_resource = match cap.resource_type {
        ResourceType::SharedRing => Some(MultiHandleResource::SharedRing(ipc::RingId::from_u64(
            cap.resource as u64,
        ))),
        ResourceType::Semaphore => Some(MultiHandleResource::Semaphore(ipc::SemId::from_u64(
            cap.resource as u64,
        ))),
        ResourceType::Channel => Some(MultiHandleResource::Channel(ipc::ChanId::from_u64(
            cap.resource as u64,
        ))),
        ResourceType::IpcPort => Some(MultiHandleResource::IpcPort {
            id: ipc::PortId::from_u64(cap.resource as u64),
            owner: owner_task,
        }),
        _ => None,
    };

    if let Some(resource) = shared_resource {
        if remaining_caps == 0 {
            let _ = resource.destroy();
        }
        return;
    }

    match cap.resource_type {
        ResourceType::File => {
            if let Ok(fd) = u32::try_from(cap.resource) {
                let _ = vfs::close(fd);
            }
        }
        ResourceType::MemoryRegion => {
            let _ =
                crate::memory::memory_region_registry().release_handle(cap.resource as u64, cap.id);
        }
        ResourceType::IpcTransport => {
            if remaining_caps == 0 {
                let tid = crate::ipc::transport::TransportId::from_u64(cap.resource as u64);
                let _ = crate::syscall::transport::TRANSPORT_MANAGER.close(tid);
            }
        }
        _ => {}
    }
}
