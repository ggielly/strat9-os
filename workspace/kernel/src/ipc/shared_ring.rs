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
    capability::CapId,
    memory::{
        allocate_mapping_cap_id, ownership_table, release_owned_block, resolve_handle,
        revoke_mapping_cap_id, unregister_mapping_identity, OwnerError, PhysFrame,
    },
    sync::SpinLock,
};
use alloc::{collections::BTreeMap, sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicU64, Ordering};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RingId(pub u64);

impl RingId {
    /// Returns this as u64.
    pub fn as_u64(self) -> u64 {
        self.0
    }
    /// Builds this from u64.
    pub fn from_u64(raw: u64) -> Self {
        Self(raw)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RingError {
    #[error("invalid size")]
    InvalidSize,
    #[error("allocation failed")]
    Alloc,
    #[error("ring not found")]
    NotFound,
}

pub struct SharedRing {
    size: usize,
    frames: Vec<PhysFrame>,
    owner_cap_ids: Vec<CapId>,
    mapping_cap_ids: Vec<CapId>,
    /// Creator-silo backing charge (v1 rings; MemObject charges separately).
    _charge: Option<RingCharge>,
}

/// Releases the creator silo's memory charge when the backing is freed.
struct RingCharge {
    account: Arc<crate::silo::SiloMemoryAccount>,
    bytes: u64,
}

impl Drop for RingCharge {
    fn drop(&mut self) {
        self.account.release(self.bytes);
    }
}

impl SharedRing {
    /// Performs the size operation.
    pub fn size(&self) -> usize {
        self.size
    }

    /// Performs the page count operation.
    pub fn page_count(&self) -> usize {
        self.frames.len()
    }

    /// Performs the frame phys addrs operation.
    pub fn frame_phys_addrs(&self) -> Vec<u64> {
        self.frames
            .iter()
            .map(|f| f.start_address.as_u64())
            .collect()
    }

    /// Returns stable mapping identities for every page in the ring.
    pub fn mapping_cap_ids(&self) -> &[CapId] {
        &self.mapping_cap_ids
    }
}

impl Drop for SharedRing {
    /// Performs the drop operation.
    fn drop(&mut self) {
        for (frame, owner_cap_id) in self.frames.drain(..).zip(self.owner_cap_ids.drain(..)) {
            let handle = resolve_handle(frame.start_address);
            if let Some(block) = unregister_mapping_identity(handle, owner_cap_id) {
                release_owned_block(block);
            }
        }
    }
}

fn rollback_ring_frames(frames: Vec<PhysFrame>, owner_cap_ids: &[CapId], registered: usize) {
    for (frame, owner_cap_id) in frames
        .iter()
        .copied()
        .zip(owner_cap_ids.iter().copied())
        .take(registered)
    {
        let handle = resolve_handle(frame.start_address);
        if let Some(block) = unregister_mapping_identity(handle, owner_cap_id) {
            release_owned_block(block);
        }
    }

    // Owner caps allocated for frames that were never registered would leak
    // otherwise.  Releasing an unknown cap is a no-op error, which we ignore.
    for owner_cap_id in owner_cap_ids.iter().copied().skip(registered) {
        let _ = revoke_mapping_cap_id(owner_cap_id);
    }

    for frame in frames.into_iter().skip(registered) {
        crate::sync::with_irqs_disabled(|token| crate::memory::free_frame(token, frame));
    }
}

/// Upper bound on a shared ring allocation.  Prevents a caller-supplied size
/// from driving `Vec::with_capacity` into capacity-overflow panic or OOM.
const MAX_RING_SIZE: usize = 64 * 1024 * 1024;
/// Hard cap on live registered rings (bounds global registry/backing).
const MAX_RINGS: usize = 1024;

static NEXT_RING_ID: AtomicU64 = AtomicU64::new(1);
static RINGS: SpinLock<Option<BTreeMap<RingId, Arc<SharedRing>>>> = SpinLock::new(None);

/// Performs the ensure registry operation.
fn ensure_registry(guard: &mut Option<BTreeMap<RingId, Arc<SharedRing>>>) {
    if guard.is_none() {
        *guard = Some(BTreeMap::new());
    }
}

/// Creates ring.
pub fn create_ring(size: usize) -> Result<RingId, RingError> {
    if size == 0 || size > MAX_RING_SIZE {
        return Err(RingError::InvalidSize);
    }
    let page_count = (size.saturating_add(4095)) / 4096;
    let bytes = (page_count as u64)
        .checked_mul(4096)
        .ok_or(RingError::InvalidSize)?;
    let charge = match crate::process::current_task_clone() {
        Some(task) => match task.process.address_space_arc().silo_memory_account() {
            Some(account) => {
                account.charge(bytes).map_err(|_| RingError::Alloc)?;
                Some(RingCharge { account, bytes })
            }
            None => None,
        },
        None => None,
    };
    let mut ring = allocate_ring(size)?;
    ring._charge = charge;
    let ring = Arc::new(ring);
    let id = RingId(NEXT_RING_ID.fetch_add(1, Ordering::Relaxed));
    let mut reg = RINGS.lock();
    ensure_registry(&mut *reg);
    let map = reg.as_mut().unwrap();
    if map.len() >= MAX_RINGS {
        return Err(RingError::Alloc);
    }
    map.insert(id, ring);
    Ok(id)
}

/// Allocate zeroed, ownership-registered frames without publishing them in
/// the global ring registry. Used by IPC v2 memory objects, whose lifetime
/// is held by handles and mappings rather than by a global id.
///
/// The frames stay alive while the returned object (its owner references)
/// or any mapping (its own per-mapping references) exists.
pub fn allocate_ring(size: usize) -> Result<SharedRing, RingError> {
    if size == 0 || size > MAX_RING_SIZE {
        return Err(RingError::InvalidSize);
    }
    let page_count = (size.saturating_add(4095)) / 4096;
    if page_count == 0 {
        return Err(RingError::InvalidSize);
    }

    let mut frames = Vec::with_capacity(page_count);
    let mut alloc_failed = false;
    for _ in 0..page_count {
        let frame =
            match crate::sync::with_irqs_disabled(|token| crate::memory::allocate_frame(token)) {
                Ok(f) => f,
                Err(_) => {
                    alloc_failed = true;
                    break;
                }
            };
        let v = crate::memory::phys_to_virt(frame.start_address.as_u64());
        unsafe { core::ptr::write_bytes(v as *mut u8, 0, 4096) };
        frames.push(frame);
    }
    if alloc_failed {
        for rollback in frames.drain(..) {
            crate::sync::with_irqs_disabled(|token| crate::memory::free_frame(token, rollback));
        }
        return Err(RingError::Alloc);
    }

    let owner_cap_ids = (0..page_count)
        .map(|_| allocate_mapping_cap_id())
        .collect::<Vec<_>>();
    let mapping_cap_ids: Vec<CapId> = (0..page_count)
        .map(|_| allocate_mapping_cap_id())
        .collect();

    let mut registered = 0usize;
    for (frame, owner_cap_id) in frames.iter().zip(owner_cap_ids.iter().copied()) {
        let handle = resolve_handle(frame.start_address);
        match ownership_table().ensure_ref(handle, owner_cap_id) {
            Ok(_) | Err(OwnerError::CapAlreadyPresent) => {
                registered += 1;
            }
            Err(error) => {
                log::warn!(
                    "ipc: failed to register shared ring owner cap={} block={:#x}/{}: {:?}",
                    owner_cap_id.as_u64(),
                    handle.base.as_u64(),
                    handle.order,
                    error
                );
                rollback_ring_frames(frames, &owner_cap_ids, registered);
                // The mapping identities were allocated but never handed to a
                // mapping: release them too.
                for cap_id in &mapping_cap_ids {
                    let _ = revoke_mapping_cap_id(*cap_id);
                }
                return Err(RingError::Alloc);
            }
        }
    }

    Ok(SharedRing {
        size,
        frames,
        owner_cap_ids,
        mapping_cap_ids,
        _charge: None,
    })
}

/// Returns ring.
pub fn get_ring(id: RingId) -> Option<Arc<SharedRing>> {
    let reg = RINGS.lock();
    reg.as_ref().and_then(|map| map.get(&id).cloned())
}

/// Destroys ring.
pub fn destroy_ring(id: RingId) -> Result<(), RingError> {
    let mut reg = RINGS.lock();
    let map = reg.as_mut().ok_or(RingError::NotFound)?;

    // ==========================================================================
    // CRITICAL: BTreeMap corruption guard
    //
    // A corrupted heap can produce a BTreeMap whose internal node pointers are
    // invalid (e.g. NULL + offset 16 = 0x10), causing remove() to page-fault.
    // Sanity-check `len()` before mutating: the ring registry never holds more
    // than a few hundred entries under normal operation.  An absurd value
    // indicates that the BTreeMap header itself has been overwritten, and
    // calling remove() would immediately dereference a bad node pointer.
    //
    // In that case we bail early rather than crash.  The heap poison detector
    // in heap.rs will identify the corrupting allocation on the next alloc/free.
    // ==========================================================================
    let len = map.len();
    if len > 10_000 {
        crate::serial_println!(
            "\x1b[1;31m[ipc] RINGS BTreeMap corrupted: len={} for id={} \u{2014} aborting remove\x1b[0m",
            len, id.as_u64()
        );
        return Err(RingError::NotFound);
    }
    crate::serial_println!("[ipc] destroy_ring(id={}) map.len={}", id.as_u64(), len);

    let ring = map.remove(&id).ok_or(RingError::NotFound)?;
    drop(reg);

    for &cap_id in ring.mapping_cap_ids() {
        let _ = revoke_mapping_cap_id(cap_id);
    }
    Ok(())
}
