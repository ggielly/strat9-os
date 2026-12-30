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
//! Logical volume manager.
//!
//! Aggregates physical volumes into a volume group and carves logical
//! volumes out of it:
//!
//! ```text
//! physical volumes        volume group               logical volumes
//!  [PV 0] ── extents ─┐
//!  [PV 1] ── extents ─┼─▶  free runs ── alloc ──▶  [LV a] LP k -> PP(copy 0..n)
//!  [PV 2] ── extents ─┘                            [LV b] ...
//! ```
//!
//! Each logical extent (LP) maps to one physical extent per mirror copy.
//! Mirror copies of an extent are always placed on distinct physical
//! volumes. Snapshots share the physical extents of their origin through a
//! reference count; writing to a shared extent first copies it
//! ([`VolumeGroup::break_sharing`]). Maintenance operations:
//!
//! - [`VolumeGroup::migrate_pv`] evacuates every extent of a physical
//!   volume onto another one, moving all references (including snapshots)
//!   in one step;
//! - [`VolumeGroup::delete_lv`] drops references and returns extents to
//!   the free pool, keeping extents still referenced by snapshots alive.
//!
//! The manager is pure bookkeeping: it does not touch disk or memory.

use alloc::{collections::BTreeMap, string::String, vec::Vec};

/// Identifier of a physical volume inside a [`VolumeGroup`].
pub type PvId = u32;

/// Identifier of a logical volume inside a [`VolumeGroup`].
pub type LvId = u32;

/// Maximum number of mirror copies for a logical extent.
pub const MAX_MIRROR_COPIES: u8 = 3;

/// Location of a physical extent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PhysicalExtent {
    /// Physical volume holding the extent.
    pub pv: PvId,
    /// Index of the extent on its physical volume.
    pub index: u64,
}

/// One copy list of a logical extent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogicalExtent {
    copies: Vec<PhysicalExtent>,
}

impl LogicalExtent {
    /// Physical copies, one per mirror copy.
    pub fn copies(&self) -> &[PhysicalExtent] {
        &self.copies
    }
}

/// A logical volume.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogicalVolume {
    id: LvId,
    name: String,
    copies: u8,
    extents: Vec<LogicalExtent>,
    origin: Option<LvId>,
}

impl LogicalVolume {
    /// Identifier of this volume.
    pub fn id(&self) -> LvId {
        self.id
    }

    /// Human-readable name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Mirror copy count.
    pub fn copies(&self) -> u8 {
        self.copies
    }

    /// Number of logical extents.
    pub fn extent_count(&self) -> u64 {
        self.extents.len() as u64
    }

    /// Origin of this snapshot, if it is one.
    pub fn origin(&self) -> Option<LvId> {
        self.origin
    }

    /// Returns `true` when this volume is a snapshot.
    pub fn is_snapshot(&self) -> bool {
        self.origin.is_some()
    }

    /// Physical copies of logical extent `lp`.
    pub fn mapping(&self, lp: u64) -> Option<&[PhysicalExtent]> {
        usize::try_from(lp)
            .ok()
            .and_then(|lp| self.extents.get(lp))
            .map(LogicalExtent::copies)
    }

    /// All logical extents.
    pub fn extents(&self) -> &[LogicalExtent] {
        &self.extents
    }
}

/// Result of [`VolumeGroup::break_sharing`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BreakSharing {
    /// Copies that were private already.
    pub private: u32,
    /// Copies that were shared and have been copied.
    pub copied: u32,
}

/// Errors returned by volume group operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum VolumeError {
    /// Extent size in blocks must be non-zero.
    #[error("extent size must be non-zero")]
    InvalidExtentSize,
    /// A request or a physical volume with no extent is meaningless.
    #[error("extent count must be non-zero")]
    InvalidExtentCount,
    /// Mirroring supports one to three copies.
    #[error("mirror copy count must be between 1 and 3")]
    InvalidCopies,
    /// A physical volume with this identifier already exists.
    #[error("duplicate physical volume")]
    DuplicatePv,
    /// No physical volume with this identifier.
    #[error("unknown physical volume")]
    UnknownPv,
    /// The physical volume still holds referenced extents.
    #[error("physical volume still holds extents")]
    PvBusy,
    /// The group does not contain enough physical volumes for the copies.
    #[error("not enough physical volumes for the requested mirroring")]
    NotEnoughPvs,
    /// Not enough free extents on the selected physical volumes.
    #[error("insufficient free space")]
    InsufficientSpace,
    /// No logical volume with this identifier.
    #[error("unknown logical volume")]
    UnknownLv,
    /// The logical extent does not exist on that volume.
    #[error("unknown logical extent")]
    UnknownLp,
    /// A logical volume with this name already exists.
    #[error("logical volume name already in use")]
    DuplicateName,
    /// Logical volume names must not be empty.
    #[error("logical volume name is empty")]
    EmptyName,
    /// Source and destination physical volumes are the same.
    #[error("source and destination physical volumes must differ")]
    SamePv,
    /// A mirror copy of a migrated extent already lives on the destination.
    #[error("destination already holds a mirror copy of a migrated extent")]
    MirrorConflict,
}

/// Free space of one physical volume, tracked as runs of free extents.
#[derive(Debug, Clone)]
struct PvSpace {
    total: u64,
    free: u64,
    /// start index -> run length, non-adjacent and non-empty.
    runs: BTreeMap<u64, u64>,
}

impl PvSpace {
    fn new(total: u64) -> Self {
        let mut runs = BTreeMap::new();
        if total > 0 {
            runs.insert(0, total);
        }
        Self {
            total,
            free: total,
            runs,
        }
    }

    fn free_count(&self) -> u64 {
        self.free
    }

    fn total_count(&self) -> u64 {
        self.total
    }

    /// Allocates one extent, returning its index.
    fn alloc(&mut self) -> Option<u64> {
        let (&start, &len) = self.runs.iter().next()?;
        if len == 1 {
            self.runs.remove(&start);
        } else {
            self.runs.remove(&start);
            self.runs.insert(start + 1, len - 1);
        }
        self.free -= 1;
        Some(start)
    }

    /// Returns extent `index` to the free pool, coalescing neighbours.
    fn release(&mut self, index: u64) {
        if index >= self.total {
            return;
        }
        // Already free? The run covering `index` may start below it, not
        // only exactly at it; checking only a key hit would double-count.
        if let Some((&start, &len)) = self.runs.range(..=index).next_back() {
            if index < start.saturating_add(len) {
                return;
            }
        }
        let mut start = index;
        let mut len = 1u64;
        if let Some((&prev_start, &prev_len)) = self.runs.range(..index).next_back() {
            if prev_start + prev_len == index {
                self.runs.remove(&prev_start);
                start = prev_start;
                len += prev_len;
            }
        }
        if let Some(next_len) = self.runs.remove(&(index + 1)) {
            len += next_len;
        }
        self.runs.insert(start, len);
        self.free += 1;
    }
}

/// A volume group: a set of physical volumes and the logical volumes built
/// on top of them.
#[derive(Debug, Clone)]
pub struct VolumeGroup {
    extent_blocks: u64,
    pvs: BTreeMap<PvId, PvSpace>,
    lvs: BTreeMap<LvId, LogicalVolume>,
    next_lv: LvId,
    refs: BTreeMap<PhysicalExtent, u32>,
}

impl VolumeGroup {
    /// Creates an empty volume group whose extents are `extent_blocks`
    /// blocks long.
    pub fn new(extent_blocks: u64) -> Result<Self, VolumeError> {
        if extent_blocks == 0 {
            return Err(VolumeError::InvalidExtentSize);
        }
        Ok(Self {
            extent_blocks,
            pvs: BTreeMap::new(),
            lvs: BTreeMap::new(),
            next_lv: 1,
            refs: BTreeMap::new(),
        })
    }

    /// Number of blocks in one extent.
    pub fn extent_blocks(&self) -> u64 {
        self.extent_blocks
    }

    /// Adds a physical volume with `extent_count` extents.
    pub fn add_pv(&mut self, pv: PvId, extent_count: u64) -> Result<(), VolumeError> {
        if extent_count == 0 {
            return Err(VolumeError::InvalidExtentCount);
        }
        if self.pvs.contains_key(&pv) {
            return Err(VolumeError::DuplicatePv);
        }
        self.pvs.insert(pv, PvSpace::new(extent_count));
        Ok(())
    }

    /// Removes an empty physical volume.
    pub fn remove_pv(&mut self, pv: PvId) -> Result<(), VolumeError> {
        let space = self.pvs.get(&pv).ok_or(VolumeError::UnknownPv)?;
        if space.free_count() != space.total_count() {
            return Err(VolumeError::PvBusy);
        }
        self.pvs.remove(&pv);
        Ok(())
    }

    /// Number of physical volumes.
    pub fn pv_count(&self) -> usize {
        self.pvs.len()
    }

    /// Physical volume identifiers in ascending order.
    pub fn pv_ids(&self) -> impl Iterator<Item = PvId> + '_ {
        self.pvs.keys().copied()
    }

    /// Total extents of a physical volume.
    pub fn pv_total(&self, pv: PvId) -> Option<u64> {
        self.pvs.get(&pv).map(PvSpace::total_count)
    }

    /// Free extents of a physical volume.
    pub fn pv_free(&self, pv: PvId) -> Option<u64> {
        self.pvs.get(&pv).map(PvSpace::free_count)
    }

    /// Total free extents across the group.
    pub fn free_extents(&self) -> u64 {
        self.pvs.values().map(PvSpace::free_count).sum()
    }

    /// Number of logical volumes.
    pub fn lv_count(&self) -> usize {
        self.lvs.len()
    }

    /// Logical volume identifiers in ascending order.
    pub fn lv_ids(&self) -> impl Iterator<Item = LvId> + '_ {
        self.lvs.keys().copied()
    }

    /// Looks up a logical volume by identifier.
    pub fn lv(&self, id: LvId) -> Option<&LogicalVolume> {
        self.lvs.get(&id)
    }

    /// Looks up a logical volume by name.
    pub fn lv_by_name(&self, name: &str) -> Option<&LogicalVolume> {
        self.lvs.values().find(|lv| lv.name == name)
    }

    /// Number of references to a physical extent (logical copies that use
    /// it, across the origin and its snapshots).
    pub fn ref_count(&self, extent: PhysicalExtent) -> u32 {
        self.refs.get(&extent).copied().unwrap_or(0)
    }

    /// Creates a logical volume of `extents` logical extents, each mirrored
    /// `copies` times on distinct physical volumes.
    pub fn create_lv(&mut self, name: &str, extents: u64, copies: u8) -> Result<LvId, VolumeError> {
        if name.is_empty() {
            return Err(VolumeError::EmptyName);
        }
        if extents == 0 {
            return Err(VolumeError::InvalidExtentCount);
        }
        if copies == 0 || copies > MAX_MIRROR_COPIES {
            return Err(VolumeError::InvalidCopies);
        }
        if self.lvs.values().any(|lv| lv.name == name) {
            return Err(VolumeError::DuplicateName);
        }
        let id = self.next_lv;
        let next_lv = id.checked_add(1).ok_or(VolumeError::InsufficientSpace)?;
        let extents = self.allocate_extents(extents, copies)?;
        self.next_lv = next_lv;
        let extents = extents
            .into_iter()
            .map(|copies| self.commit_extent(copies))
            .collect();
        let lv = LogicalVolume {
            id,
            name: String::from(name),
            copies,
            extents,
            origin: None,
        };
        self.lvs.insert(id, lv);
        Ok(id)
    }

    /// Extends a logical volume by `additional` logical extents, keeping
    /// its mirror copy count.
    pub fn extend_lv(&mut self, id: LvId, additional: u64) -> Result<(), VolumeError> {
        if additional == 0 {
            return Err(VolumeError::InvalidExtentCount);
        }
        let copies = self.lvs.get(&id).ok_or(VolumeError::UnknownLv)?.copies;
        let allocated = self.allocate_extents(additional, copies)?;
        let committed: Vec<LogicalExtent> = allocated
            .into_iter()
            .map(|copies| self.commit_extent(copies))
            .collect();
        let lv = self.lvs.get_mut(&id).ok_or(VolumeError::UnknownLv)?;
        lv.extents.extend(committed);
        Ok(())
    }

    /// Creates a snapshot of `origin` under `name`.
    ///
    /// The snapshot starts with the exact same extent mapping as its
    /// origin; the shared physical extents gain a reference and are only
    /// copied when one side writes to them ([`Self::break_sharing`]).
    pub fn snapshot_lv(&mut self, origin: LvId, name: &str) -> Result<LvId, VolumeError> {
        if name.is_empty() {
            return Err(VolumeError::EmptyName);
        }
        if self.lvs.values().any(|lv| lv.name == name) {
            return Err(VolumeError::DuplicateName);
        }
        let extents = self
            .lvs
            .get(&origin)
            .ok_or(VolumeError::UnknownLv)?
            .extents
            .clone();
        let id = self.next_lv;
        let next_lv = id.checked_add(1).ok_or(VolumeError::InsufficientSpace)?;
        // Validate every refcount before mutating so overflow cannot leave a
        // partially incremented snapshot behind.
        for extent in &extents {
            for copy in &extent.copies {
                if self.ref_count(*copy) == u32::MAX {
                    return Err(VolumeError::InsufficientSpace);
                }
            }
        }
        self.next_lv = next_lv;
        for extent in &extents {
            for copy in &extent.copies {
                *self.refs.entry(*copy).or_insert(0) += 1;
            }
        }
        let copies = self.lvs[&origin].copies;
        self.lvs.insert(
            id,
            LogicalVolume {
                id,
                name: String::from(name),
                copies,
                extents,
                origin: Some(origin),
            },
        );
        Ok(id)
    }

    /// Deletes a logical volume, releasing its references to physical
    /// extents. Extents still referenced by a snapshot remain allocated.
    pub fn delete_lv(&mut self, id: LvId) -> Result<(), VolumeError> {
        let lv = self.lvs.remove(&id).ok_or(VolumeError::UnknownLv)?;
        for extent in &lv.extents {
            for copy in &extent.copies {
                self.decref(*copy);
            }
        }
        Ok(())
    }

    /// Copies the shared copies of logical extent `lp` on `id` so that the
    /// returned mapping is private and safe to write.
    ///
    /// Copies that are already private are left untouched. The operation
    /// is all-or-nothing: if a private extent cannot be allocated, no
    /// mapping changes.
    pub fn break_sharing(&mut self, id: LvId, lp: u64) -> Result<BreakSharing, VolumeError> {
        let (extent_index, copies) = {
            let lv = self.lvs.get(&id).ok_or(VolumeError::UnknownLv)?;
            let extent_index = usize::try_from(lp).map_err(|_| VolumeError::UnknownLp)?;
            let extent = lv.extents.get(extent_index).ok_or(VolumeError::UnknownLp)?;
            (extent_index, extent.copies.clone())
        };

        let mut shared = 0u32;
        let mut private = 0u32;
        for copy in &copies {
            if self.ref_count(*copy) > 1 {
                shared += 1;
            } else {
                private += 1;
            }
        }
        if shared == 0 {
            return Ok(BreakSharing { private, copied: 0 });
        }

        // Physical volumes already used by copies that stay in place must
        // not host the replacement copies of this logical extent.
        let mut reserved: Vec<PvId> = copies
            .iter()
            .filter(|copy| self.ref_count(**copy) <= 1)
            .map(|copy| copy.pv)
            .collect();

        let mut replacements: Vec<(usize, PhysicalExtent)> = Vec::new();
        for (pos, copy) in copies.iter().enumerate() {
            if self.ref_count(*copy) <= 1 {
                continue;
            }
            let chosen = match self.alloc_on_other_pv(&reserved, Some(copy.pv)) {
                Some(extent) => extent,
                None => {
                    // Roll back extents reserved by this call.
                    for (_, new_extent) in replacements {
                        self.free_space(new_extent);
                    }
                    return Err(VolumeError::InsufficientSpace);
                }
            };
            reserved.push(chosen.pv);
            replacements.push((pos, chosen));
        }

        let mut updated = copies;
        for (pos, new_extent) in replacements {
            let old = updated[pos];
            self.decref(old);
            *self.refs.entry(new_extent).or_insert(0) += 1;
            updated[pos] = new_extent;
        }
        self.lvs.get_mut(&id).ok_or(VolumeError::UnknownLv)?.extents[extent_index].copies = updated;

        Ok(BreakSharing {
            private,
            copied: shared,
        })
    }

    /// Evacuates every extent stored on `from` to free extents on `to`.
    ///
    /// All references to a moved physical extent (including those held by
    /// snapshots) are rewritten together, so the origin and its snapshots
    /// keep sharing the same copy. Returns the number of physical extents
    /// moved.
    pub fn migrate_pv(&mut self, from: PvId, to: PvId) -> Result<u64, VolumeError> {
        if from == to {
            return Err(VolumeError::SamePv);
        }
        if !self.pvs.contains_key(&from) {
            return Err(VolumeError::UnknownPv);
        }
        if !self.pvs.contains_key(&to) {
            return Err(VolumeError::UnknownPv);
        }

        let to_move: Vec<(PhysicalExtent, u32)> = self
            .refs
            .iter()
            .filter(|(extent, _)| extent.pv == from)
            .map(|(extent, refs)| (*extent, *refs))
            .collect();
        if to_move.is_empty() {
            return Ok(0);
        }
        // A destination physical volume that already hosts another mirror
        // copy of an extent being moved would collapse two copies onto the
        // same volume; reject the migration before touching anything.
        let mirror_conflict = self.lvs.values().any(|lv| {
            lv.extents.iter().any(|extent| {
                extent.copies.iter().any(|copy| copy.pv == from)
                    && extent.copies.iter().any(|copy| copy.pv == to)
            })
        });
        if mirror_conflict {
            return Err(VolumeError::MirrorConflict);
        }
        let needed = to_move.len() as u64;
        let available = self.pvs.get(&to).map(PvSpace::free_count).unwrap_or(0);
        if available < needed {
            return Err(VolumeError::InsufficientSpace);
        }

        let mut mapping: BTreeMap<PhysicalExtent, PhysicalExtent> = BTreeMap::new();
        for (old, _) in &to_move {
            let index = self
                .pvs
                .get_mut(&to)
                .and_then(PvSpace::alloc)
                .ok_or(VolumeError::InsufficientSpace)?;
            mapping.insert(*old, PhysicalExtent { pv: to, index });
        }

        for (old, refs) in &to_move {
            let new = mapping[old];
            self.refs.remove(old);
            self.refs.insert(new, *refs);
            self.free_space(*old);
        }
        for lv in self.lvs.values_mut() {
            for extent in &mut lv.extents {
                for copy in &mut extent.copies {
                    if let Some(new) = mapping.get(copy) {
                        *copy = *new;
                    }
                }
            }
        }
        Ok(needed)
    }

    /// Translates a block offset inside logical volume `id` into the
    /// physical extent and offset within it for mirror copy `copy`.
    pub fn map_block(&self, id: LvId, block: u64, copy: u8) -> Option<(PhysicalExtent, u64)> {
        let lv = self.lvs.get(&id)?;
        let lp = block / self.extent_blocks;
        let offset = block % self.extent_blocks;
        let copies = lv.mapping(lp)?;
        let extent = copies.get(copy as usize)?;
        Some((*extent, offset))
    }

    /// Allocates `count` logical extents of `copies` physical copies each,
    /// without recording references yet. Rolls back on failure.
    fn allocate_extents(
        &mut self,
        count: u64,
        copies: u8,
    ) -> Result<Vec<Vec<PhysicalExtent>>, VolumeError> {
        let count_usize = usize::try_from(count).map_err(|_| VolumeError::InsufficientSpace)?;
        let mut out = Vec::new();
        out.try_reserve_exact(count_usize)
            .map_err(|_| VolumeError::InsufficientSpace)?;
        for _ in 0..count_usize {
            match self.alloc_extent(copies) {
                Ok(extent) => out.push(extent),
                Err(err) => {
                    for extent in out {
                        for pe in extent {
                            self.free_space(pe);
                        }
                    }
                    return Err(err);
                }
            }
        }
        Ok(out)
    }

    /// Allocates one extent made of `copies` physical extents on distinct
    /// physical volumes, preferring the emptiest volume for each copy.
    fn alloc_extent(&mut self, copies: u8) -> Result<Vec<PhysicalExtent>, VolumeError> {
        if (self.pvs.len() as u32) < copies as u32 {
            return Err(VolumeError::NotEnoughPvs);
        }
        let mut candidates: Vec<PvId> = self
            .pvs
            .iter()
            .filter(|(_, space)| space.free_count() > 0)
            .map(|(id, _)| *id)
            .collect();
        if candidates.len() < copies as usize {
            return Err(VolumeError::InsufficientSpace);
        }
        candidates.sort_unstable_by_key(|id| (core::cmp::Reverse(self.pvs[id].free_count()), *id));
        let mut out = Vec::with_capacity(copies as usize);
        for pv in candidates.into_iter().take(copies as usize) {
            let space = self.pvs.get_mut(&pv).ok_or(VolumeError::UnknownPv)?;
            let index = space.alloc().ok_or(VolumeError::InsufficientSpace)?;
            out.push(PhysicalExtent { pv, index });
        }
        Ok(out)
    }

    /// Allocates one physical extent on a physical volume not listed in
    /// `reserved`, preferring `preferred` when it is allowed.
    fn alloc_on_other_pv(
        &mut self,
        reserved: &[PvId],
        preferred: Option<PvId>,
    ) -> Option<PhysicalExtent> {
        let mut best: Option<(PvId, u64)> = None;
        for (pv, space) in &self.pvs {
            if reserved.contains(pv) || space.free_count() == 0 {
                continue;
            }
            if Some(*pv) == preferred {
                best = Some((*pv, space.free_count()));
                break;
            }
            let free = space.free_count();
            let better = match best {
                None => true,
                Some((best_pv, best_free)) => {
                    free > best_free || (free == best_free && *pv < best_pv)
                }
            };
            if better {
                best = Some((*pv, free));
            }
        }
        let (pv, _) = best?;
        let index = self.pvs.get_mut(&pv)?.alloc()?;
        Some(PhysicalExtent { pv, index })
    }

    /// Records the references of a freshly allocated extent.
    fn commit_extent(&mut self, copies: Vec<PhysicalExtent>) -> LogicalExtent {
        for pe in &copies {
            *self.refs.entry(*pe).or_insert(0) += 1;
        }
        LogicalExtent { copies }
    }

    fn decref(&mut self, extent: PhysicalExtent) {
        let remove = match self.refs.get_mut(&extent) {
            Some(count) if *count > 1 => {
                *count -= 1;
                false
            }
            Some(_) => true,
            None => false,
        };
        if remove {
            self.refs.remove(&extent);
            self.free_space(extent);
        }
    }

    fn free_space(&mut self, extent: PhysicalExtent) {
        if let Some(space) = self.pvs.get_mut(&extent.pv) {
            space.release(extent.index);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vg_with(pvs: &[(PvId, u64)]) -> VolumeGroup {
        let mut vg = VolumeGroup::new(8).unwrap();
        for (id, extents) in pvs {
            vg.add_pv(*id, *extents).unwrap();
        }
        vg
    }

    #[test]
    fn pv_space_release_inside_existing_run_is_a_noop() {
        let mut space = PvSpace::new(4);
        assert_eq!(space.alloc(), Some(0));
        assert_eq!(space.alloc(), Some(1));
        space.release(0);
        // Runs are now [0..1) and [2..4). Freeing 1 coalesces to [0..4).
        space.release(1);
        assert_eq!(space.free_count(), 4);
        assert_eq!(space.runs.get(&0), Some(&4));
        // 2 is covered by the middle of that run, not a run start.
        space.release(2);
        assert_eq!(space.free_count(), 4);
        assert_eq!(space.runs.len(), 1);
        assert_eq!(space.runs.get(&0), Some(&4));
        assert_eq!(space.alloc(), Some(0));
        assert_eq!(space.free_count(), 3);
    }

    #[test]
    fn absurd_extent_request_fails_cleanly() {
        let mut vg = vg_with(&[(0, 4)]);
        assert_eq!(
            vg.create_lv("huge", u64::MAX, 1).unwrap_err(),
            VolumeError::InsufficientSpace
        );
        assert_eq!(vg.lv_count(), 0);
        assert_eq!(vg.free_extents(), 4);
    }

    #[test]
    fn pv_space_coalesces_adjacent_runs() {
        let mut space = PvSpace::new(4);
        assert_eq!(space.free_count(), 4);
        let a = space.alloc().unwrap();
        let b = space.alloc().unwrap();
        let c = space.alloc().unwrap();
        let d = space.alloc().unwrap();
        assert!(space.alloc().is_none());
        assert_eq!((a, b, c, d), (0, 1, 2, 3));
        space.release(b);
        space.release(d);
        space.release(c);
        space.release(a);
        assert_eq!(space.free_count(), 4);
        assert_eq!(space.runs.len(), 1);
        assert_eq!(space.runs.get(&0), Some(&4));
    }

    #[test]
    fn create_requires_valid_parameters() {
        let mut vg = vg_with(&[(0, 4)]);
        assert_eq!(
            VolumeGroup::new(0).unwrap_err(),
            VolumeError::InvalidExtentSize
        );
        assert_eq!(vg.add_pv(0, 4).unwrap_err(), VolumeError::DuplicatePv);
        assert_eq!(
            vg.add_pv(1, 0).unwrap_err(),
            VolumeError::InvalidExtentCount
        );
        assert_eq!(vg.create_lv("", 1, 1).unwrap_err(), VolumeError::EmptyName);
        assert_eq!(
            vg.create_lv("x", 0, 1).unwrap_err(),
            VolumeError::InvalidExtentCount
        );
        assert_eq!(
            vg.create_lv("x", 1, 0).unwrap_err(),
            VolumeError::InvalidCopies
        );
        assert_eq!(
            vg.create_lv("x", 1, MAX_MIRROR_COPIES + 1).unwrap_err(),
            VolumeError::InvalidCopies
        );
    }

    #[test]
    fn create_allocates_distinct_mirror_copies() {
        let mut vg = vg_with(&[(0, 4), (1, 4), (2, 4)]);
        let lv = vg.create_lv("mirror", 3, 2).unwrap();
        let lv = vg.lv(lv).unwrap();
        assert_eq!(lv.extent_count(), 3);
        assert_eq!(lv.copies(), 2);
        for lp in 0..3 {
            let copies = lv.mapping(lp).unwrap();
            assert_eq!(copies.len(), 2);
            assert_ne!(copies[0].pv, copies[1].pv);
        }
        assert_eq!(vg.free_extents(), 12 - 3 * 2);
        assert_eq!(
            vg.create_lv("mirror", 1, 1).unwrap_err(),
            VolumeError::DuplicateName
        );
    }

    #[test]
    fn create_fails_without_enough_physical_volumes() {
        let mut vg = vg_with(&[(0, 8)]);
        assert_eq!(
            vg.create_lv("mirror", 1, 2).unwrap_err(),
            VolumeError::NotEnoughPvs
        );
        assert_eq!(vg.lv_count(), 0);
    }

    #[test]
    fn create_rolls_back_when_space_runs_out() {
        let mut vg = vg_with(&[(0, 2), (1, 2)]);
        assert_eq!(
            vg.create_lv("big", 3, 2).unwrap_err(),
            VolumeError::InsufficientSpace
        );
        assert_eq!(vg.free_extents(), 4);
        assert_eq!(vg.lv_count(), 0);
    }

    #[test]
    fn extend_keeps_copies_and_can_fail_atomically() {
        let mut vg = vg_with(&[(0, 3), (1, 3)]);
        let lv = vg.create_lv("data", 1, 2).unwrap();
        vg.extend_lv(lv, 1).unwrap();
        assert_eq!(vg.lv(lv).unwrap().extent_count(), 2);
        assert_eq!(vg.free_extents(), 2);

        assert_eq!(
            vg.extend_lv(lv, 2).unwrap_err(),
            VolumeError::InsufficientSpace
        );
        assert_eq!(vg.lv(lv).unwrap().extent_count(), 2);
        assert_eq!(vg.free_extents(), 2);
        assert_eq!(vg.extend_lv(99, 1).unwrap_err(), VolumeError::UnknownLv);
        assert_eq!(
            vg.extend_lv(lv, 0).unwrap_err(),
            VolumeError::InvalidExtentCount
        );
    }

    #[test]
    fn snapshot_shares_extents_and_break_sharing_copies_only_shared_ones() {
        let mut vg = vg_with(&[(0, 8), (1, 8)]);
        let origin = vg.create_lv("origin", 2, 1).unwrap();
        let snap = vg.snapshot_lv(origin, "snap").unwrap();
        assert!(vg.lv(snap).unwrap().is_snapshot());
        assert_eq!(vg.lv(snap).unwrap().origin(), Some(origin));
        assert_eq!(
            vg.lv(snap).unwrap().mapping(0),
            vg.lv(origin).unwrap().mapping(0)
        );

        let shared = vg.lv(origin).unwrap().mapping(0).unwrap()[0];
        assert_eq!(vg.ref_count(shared), 2);

        let result = vg.break_sharing(origin, 0).unwrap();
        assert_eq!(
            result,
            BreakSharing {
                private: 0,
                copied: 1
            }
        );
        let new_copy = vg.lv(origin).unwrap().mapping(0).unwrap()[0];
        assert_ne!(new_copy, shared);
        assert_eq!(vg.ref_count(shared), 1);
        assert_eq!(vg.ref_count(new_copy), 1);
        // Snapshot still sees the original extent.
        assert_eq!(vg.lv(snap).unwrap().mapping(0).unwrap()[0], shared);

        // Extent 1 is still shared, breaking the snapshot side copies it.
        let result = vg.break_sharing(snap, 1).unwrap();
        assert_eq!(
            result,
            BreakSharing {
                private: 0,
                copied: 1
            }
        );

        // Breaking an already private extent is a no-op.
        let result = vg.break_sharing(origin, 0).unwrap();
        assert_eq!(
            result,
            BreakSharing {
                private: 1,
                copied: 0
            }
        );
    }

    #[test]
    fn break_sharing_handles_mirrors_and_failure_rolls_back() {
        let mut vg = vg_with(&[(0, 4), (1, 4)]);
        let origin = vg.create_lv("origin", 1, 2).unwrap();
        let snap = vg.snapshot_lv(origin, "snap").unwrap();
        let snap_before = vg.lv(snap).unwrap().mapping(0).unwrap().to_vec();
        assert_eq!(vg.free_extents(), 6);

        // Both copies shared: two private extents are allocated.
        let result = vg.break_sharing(origin, 0).unwrap();
        assert_eq!(
            result,
            BreakSharing {
                private: 0,
                copied: 2
            }
        );
        let copies = vg.lv(origin).unwrap().mapping(0).unwrap();
        assert_eq!(copies.len(), 2);
        assert_ne!(copies[0].pv, copies[1].pv);
        assert_eq!(vg.free_extents(), 4);
        assert_eq!(
            vg.lv(snap).unwrap().mapping(0).unwrap(),
            snap_before.as_slice()
        );

        // Only one physical volume still has room: the origin snapshot
        // cannot be broken and nothing changes.
        let mut tight = vg_with(&[(0, 2), (1, 1)]);
        let strict = tight.create_lv("tight", 1, 2).unwrap();
        let shadow = tight.snapshot_lv(strict, "shadow").unwrap();
        let strict_before = tight.lv(strict).unwrap().mapping(0).unwrap().to_vec();
        let shadow_before = tight.lv(shadow).unwrap().mapping(0).unwrap().to_vec();
        let refs_before: Vec<u32> = strict_before
            .iter()
            .map(|pe| tight.ref_count(*pe))
            .collect();
        assert_eq!(
            tight.break_sharing(strict, 0).unwrap_err(),
            VolumeError::InsufficientSpace
        );
        assert_eq!(
            tight.lv(strict).unwrap().mapping(0).unwrap(),
            strict_before.as_slice()
        );
        assert_eq!(
            tight.lv(shadow).unwrap().mapping(0).unwrap(),
            shadow_before.as_slice()
        );
        assert_eq!(
            strict_before
                .iter()
                .map(|pe| tight.ref_count(*pe))
                .collect::<Vec<_>>(),
            refs_before
        );
        assert_eq!(tight.free_extents(), 1);
    }

    #[test]
    fn delete_keeps_extents_referenced_by_snapshots() {
        let mut vg = vg_with(&[(0, 8)]);
        let origin = vg.create_lv("origin", 2, 1).unwrap();
        let snap = vg.snapshot_lv(origin, "snap").unwrap();
        assert_eq!(vg.free_extents(), 6);
        vg.delete_lv(origin).unwrap();
        assert_eq!(vg.free_extents(), 6);
        assert_eq!(vg.lv(snap).unwrap().extent_count(), 2);
        // Snapshot still owns the extents: the extent stays busy.
        let pe = vg.lv(snap).unwrap().mapping(0).unwrap()[0];
        assert_eq!(vg.ref_count(pe), 1);

        vg.delete_lv(snap).unwrap();
        assert_eq!(vg.free_extents(), 8);
        assert_eq!(vg.lv_count(), 0);
        assert_eq!(vg.delete_lv(snap).unwrap_err(), VolumeError::UnknownLv);
    }

    #[test]
    fn migrate_pv_moves_all_references_atomically() {
        let mut vg = vg_with(&[(0, 4), (1, 4)]);
        let origin = vg.create_lv("origin", 2, 1).unwrap();
        let snap = vg.snapshot_lv(origin, "snap").unwrap();
        let before: BTreeMap<u64, PhysicalExtent> = (0..2)
            .map(|lp| (lp, vg.lv(origin).unwrap().mapping(lp).unwrap()[0]))
            .collect();
        let from_pv0 = before.values().filter(|pe| pe.pv == 0).count();
        assert_eq!(from_pv0, 1);

        let moved = vg.migrate_pv(0, 1).unwrap();
        assert_eq!(moved, 1);
        assert_eq!(vg.pv_free(0), Some(4));
        assert_eq!(vg.pv_free(1), Some(2));
        for (lp, old) in before {
            let now = vg.lv(origin).unwrap().mapping(lp).unwrap()[0];
            if old.pv == 0 {
                assert_eq!(now.pv, 1);
                assert_ne!(now, old);
                assert_eq!(vg.ref_count(old), 0);
            } else {
                assert_eq!(now, old);
            }
            // Origin and snapshot still share the (moved) extent.
            assert_eq!(vg.ref_count(now), 2);
            assert_eq!(vg.lv(snap).unwrap().mapping(lp).unwrap()[0], now);
        }
    }

    #[test]
    fn migrate_pv_rejects_mirror_collapse() {
        let mut vg = vg_with(&[(0, 2), (1, 2)]);
        let lv = vg.create_lv("mirror", 1, 2).unwrap();
        let before = vg.lv(lv).unwrap().mapping(0).unwrap().to_vec();
        assert_eq!(before.len(), 2);
        // Both physical volumes already hold a copy of the extent.
        assert_eq!(
            vg.migrate_pv(0, 1).unwrap_err(),
            VolumeError::MirrorConflict
        );
        assert_eq!(vg.lv(lv).unwrap().mapping(0).unwrap(), before.as_slice());
        assert_eq!(vg.pv_free(0), Some(1));
        assert_eq!(vg.pv_free(1), Some(1));
    }

    #[test]
    fn migrate_pv_checks_space_and_parameters() {
        let mut vg = vg_with(&[(0, 4), (1, 1)]);
        vg.create_lv("data", 2, 1).unwrap();
        assert_eq!(
            vg.migrate_pv(0, 1).unwrap_err(),
            VolumeError::InsufficientSpace
        );
        assert_eq!(vg.migrate_pv(0, 0).unwrap_err(), VolumeError::SamePv);
        assert_eq!(vg.migrate_pv(0, 9).unwrap_err(), VolumeError::UnknownPv);
        assert_eq!(vg.migrate_pv(9, 0).unwrap_err(), VolumeError::UnknownPv);
        // Nothing moved on failure.
        assert_eq!(vg.pv_free(0), Some(2));
    }

    #[test]
    fn migrate_empty_pv_is_a_noop() {
        let mut vg = vg_with(&[(0, 4), (1, 4)]);
        assert_eq!(vg.migrate_pv(0, 1).unwrap(), 0);
    }

    #[test]
    fn remove_pv_requires_it_to_be_empty() {
        let mut vg = vg_with(&[(0, 4), (1, 4)]);
        assert!(vg.remove_pv(1).is_ok());
        assert_eq!(vg.remove_pv(1).unwrap_err(), VolumeError::UnknownPv);
        let lv = vg.create_lv("data", 2, 1).unwrap();
        assert_eq!(vg.remove_pv(0).unwrap_err(), VolumeError::PvBusy);
        vg.delete_lv(lv).unwrap();
        assert!(vg.remove_pv(0).is_ok());
        assert_eq!(vg.pv_count(), 0);
    }

    #[test]
    fn invalid_lookup_errors() {
        let mut vg = vg_with(&[(0, 2)]);
        let lv = vg.create_lv("data", 1, 1).unwrap();
        assert_eq!(vg.lv(99), None);
        assert_eq!(vg.lv_by_name("data").map(LogicalVolume::id), Some(lv));
        assert_eq!(vg.lv_by_name("nope"), None);
        assert_eq!(vg.break_sharing(99, 0).unwrap_err(), VolumeError::UnknownLv);
        assert_eq!(vg.break_sharing(lv, 5).unwrap_err(), VolumeError::UnknownLp);
        assert_eq!(vg.snapshot_lv(99, "s").unwrap_err(), VolumeError::UnknownLv);
        assert_eq!(vg.snapshot_lv(lv, "").unwrap_err(), VolumeError::EmptyName);
        assert_eq!(
            vg.snapshot_lv(lv, "data").unwrap_err(),
            VolumeError::DuplicateName
        );
    }

    #[test]
    fn block_translation_spans_extents_and_copies() {
        let mut vg = vg_with(&[(0, 2), (1, 2)]);
        let lv = vg.create_lv("data", 2, 1).unwrap();
        let (first, off) = vg.map_block(lv, 0, 0).unwrap();
        assert_eq!(off, 0);
        assert_eq!(vg.map_block(lv, 7, 0).unwrap(), (first, 7));
        let (second, off) = vg.map_block(lv, 8, 0).unwrap();
        assert_ne!(second, first);
        assert_eq!(off, 0);
        assert_eq!(vg.map_block(lv, 15, 0).unwrap(), (second, 7));
        assert_eq!(vg.map_block(lv, 16, 0), None);
        assert_eq!(vg.map_block(lv, 0, 1), None);
        assert_eq!(vg.map_block(99, 0, 0), None);
    }

    #[test]
    fn options_and_iterators_are_stable() {
        let mut vg = VolumeGroup::new(16).unwrap();
        vg.add_pv(2, 2).unwrap();
        vg.add_pv(1, 3).unwrap();
        assert_eq!(vg.pv_ids().collect::<Vec<_>>(), alloc::vec![1, 2]);
        assert_eq!(vg.pv_total(1), Some(3));
        assert_eq!(vg.pv_total(9), None);
        assert_eq!(vg.pv_free(9), None);
        let a = vg.create_lv("a", 1, 1).unwrap();
        let b = vg.create_lv("b", 1, 1).unwrap();
        assert_eq!(vg.lv_ids().collect::<Vec<_>>(), alloc::vec![a, b]);
        assert_eq!(vg.extent_blocks(), 16);
        assert_eq!(vg.lv(a).unwrap().name(), "a");
    }
}
