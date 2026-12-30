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

//! s9vm : registry of virtual worlds and guest memory.
//!
//! This layer keeps the world registry (opaque identifier, name, owning silo,
//! state) and owns, for each world, its guest memory: pinned frames, GPA map
//! (`GuestMap`) and second-level translation tables (`SecondLevelMemory`).
//!
//! Invariants:
//! - a guest frame is **pinned** for as long as the world lives (never
//!   swapped, never freed);
//! - destruction order frees the translation tables first, then the guest
//!   frames;
//! - no frame allocation is done while holding the registry lock: memory is
//!   taken out of the registry, manipulated, then put back in place.
//!
//! No policy is decided here: access checks are done by the syscall layer
//! (capabilities).

use alloc::{boxed::Box, collections::BTreeMap, sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};

use crate::{
    hardware::iommu::{DmaProt, Domain as HardwareIommuDomain, FaultPolicy, MappingKind, Sbdf},
    memory::frame::{FrameAllocOptions, FramePurpose, PhysFrame},
    process::{kthread, scheduler::now_ns, sleep_current_task_ticks, TaskId},
    s9vm::{
        ap_sched::AutoSched,
        apic::LocalApic,
        apicv::{Apicv, PostOutcome},
        backend::{HwVcpu, VcpuOps},
        caps::HwCaps,
        display::{self, DisplayModel},
        emulate::{interrupt_action, interrupt_deliverable, InterruptAction},
        exit::{self, ExitClass},
        exitqueue::{run_request_available, take_run_result, ExitQueue},
        guest::{FixedBits, GuestState},
        image::{Image, Segment},
        iommu::{DeviceId, DomainId, IommuError, IommuModel, MAX_ENTRIES_PER_DOMAIN},
        machine::Machine,
        memmap::{contiguous_2m_aligned, perms_from_abi, GuestMap, MapError, MAX_GPA},
        migrate::{
            self, MemoryPins, MigrationPhase, SourcePhase, TargetPhase,
        },
        mmu::{EptMemType, Perms as MmuPerms, PAGE_SIZE},
        smp::{SmpController, DEFAULT_TSC_HZ},
        smp_ipi::{self, IpiAction},
        msr::MsrStateSnapshot,
        snapshot::{
            CpuStateSnapshot, DeviceState, FpuStateSnapshot, MemoryRegion, SnapshotError,
            VcpuSnapshot as SnapshotVcpu, WorldSnapshot,
        },
        system::{cr8_to_tpr, decode_cr8_access, tpr_to_cr8, Cr8Access},
        timing::{ExitLatencyHistogram, WorldTiming, EXIT_LATENCY_BUCKETS},
        vbe::{LfbConfig, PixelFormat, LFB_BASE, MAX_LFB_BYTES},
        vcpu::{ExitInfo, SecondLevelMemory, VcpuError},
        vga::Vga,
        virtio_blk::VirtioBlk,
        virtio_input as vi,
    },
    sync::{SpinLock, SpinLockGuard, WaitQueue},
};
use strat9_abi::vmm::{
    exit_kind, migration_ctl, migration_direction, migration_phase, VmmExitEvent, VmmMigrationCtl,
    VmmMigrationStatus, VmmRegs, VMM_DISK_DEFAULT_BYTES, VMM_DISK_MAX_BYTES, VMM_DISK_SECTOR_SIZE,
    VMM_IOMMU_MAX_MAP_BYTES, VMM_MIGRATION_MAX_CHUNK, VMM_MIGRATION_VERSION, VMM_SNAPSHOT_MAX_BYTES,
    VmmDisplayInfo, VmmDisplayInputEvent, VmmDisplayReadRequest, VMM_DISPLAY_FLAG_ABSOLUTE,
    VMM_DISPLAY_ABI_VERSION, VMM_DISPLAY_INPUT_KEY, VMM_DISPLAY_INPUT_POINTER,
    VMM_DISPLAY_INPUT_RELEASE_ALL, VMM_DISPLAY_MAX_READ, VMM_DISPLAY_MODE_PIXELS,
    VMM_DISPLAY_MODE_TEXT, VMM_DISK_MAX_CHUNKED_BYTES,
};

/// Maximum number of simultaneous worlds (safety bound).
pub const MAX_WORLDS: usize = 64;
/// Maximum length of a name.
pub const NAME_MAX: usize = 32;
/// Maximum number of vCPUs per world (safety bound, before quotas).
pub const MAX_VCPUS_PER_WORLD: usize = 32;
/// Maximum number of guest modules/initrd ranges per world.
pub const MAX_MODULES_PER_WORLD: usize = 4;
/// Maximum size of one guest module copied through `SYS_VMM_LOAD_MODULE`.
pub const MAX_MODULE_BYTES: usize = 64 * 1024 * 1024;
/// Maximum length of the guest command line stored by `SYS_VMM_SET_CMDLINE`.
pub const CMDLINE_MAX: usize = 256;
/// Maximum bytes covered by one `SYS_VMM_MAP_IOMMU` request (1 GiB).
pub const IOMMU_MAX_MAP_BYTES: u64 = VMM_IOMMU_MAX_MAP_BYTES;
/// Granularity of one IOMMU leaf installed by `SYS_VMM_MAP_IOMMU`.
const IOMMU_PAGE_SIZE: u64 = PAGE_SIZE;
/// Size of a large IOMMU leaf (2 MiB) installed when `REQUIRE_2M` is set.
const IOMMU_LARGE_PAGE_SIZE: u64 = 2 * 1024 * 1024;
/// Default guest page quota (1 GiB).
pub const DEFAULT_QUOTA_PAGES: u64 = 262_144;
/// `RFLAGS.IF`: the guest is interruptible.
const RFLAGS_IF: u64 = 1 << 9;
/// Maximum bytes queued for the guest console at once.
pub const MAX_CONSOLE_PENDING: usize = 64 * 1024;
/// Maximum bytes of console output kept for the user side.
pub const MAX_CONSOLE_OUTPUT: usize = 64 * 1024;
/// Maximum pending display input events per world.
pub const MAX_DISPLAY_INPUT_QUEUE: usize = 64;
/// VGA text framebuffer base (guest physical).
const VGA_TEXT_GPA: u64 = 0xB8000;
/// VGA text grid geometry synchronized in phase 1 (80×25 cells).
const VGA_TEXT_COLS: u32 = 80;
const VGA_TEXT_ROWS: u32 = 25;
/// VGA mode 13h geometry (320×200, 8 bpp, linear).
const VGA_MODE13H_WIDTH: u16 = 320;
const VGA_MODE13H_HEIGHT: u16 = 200;
/// BIOS data area cursor word (low byte = column, high byte = row).
const BDA_CURSOR_GPA: u64 = 0x450;
/// Maximum frames queued for the guest network device.
pub const MAX_PENDING_FRAMES: usize = 64;
/// Maximum size of one injected network frame.
pub const MAX_FRAME_SIZE: usize = 64 * 1024;
/// Maximum number of guest-transmitted frames buffered for the network
/// front-end.
pub const MAX_NETWORK_OUTPUT_FRAMES: usize = 64;
/// Maximum number of guest-transmitted octets buffered for the network
/// front-end.
pub const MAX_NETWORK_OUTPUT_BYTES: usize = 256 * 1024;

/// Atomic world-control bit: stop accepting guest entries until resumed.
const WORLD_PAUSED: u8 = 1 << 0;
/// Atomic world-control bit: teardown has started.
const WORLD_CLOSING: u8 = 1 << 1;
/// Atomic world-control bit: a migration session owns the world.
const WORLD_MIGRATING: u8 = 1 << 2;

/// Public record of a world.
#[derive(Debug, Clone, Copy)]
pub struct WorldRecord {
    /// Opaque identifier (never 0).
    pub id: u64,
    /// Name (truncated UTF-8, zero-padded).
    pub name: [u8; NAME_MAX],
    /// Usable length of the name.
    pub name_len: u8,
    /// Owning silo (0 = kernel world).
    pub silo_id: u32,
    /// State (`strat9_abi::vmm::state` constants).
    pub state: u32,
    /// Number of registered vCPUs.
    pub vcpu_count: u32,
    /// Mapped guest pages.
    pub mapped_pages: u64,
}

impl WorldRecord {
    fn new(id: u64, name: &[u8], silo_id: u32) -> Self {
        let mut stored = [0u8; NAME_MAX];
        let length = name.len().min(NAME_MAX);
        stored[..length].copy_from_slice(&name[..length]);
        Self {
            id,
            name: stored,
            name_len: length as u8,
            silo_id,
            state: strat9_abi::vmm::state::CREATED,
            vcpu_count: 0,
            mapped_pages: 0,
        }
    }

    /// Name as a slice of usable bytes.
    pub fn name_slice(&self) -> &[u8] {
        &self.name[..self.name_len as usize]
    }
}

/// Cumulative execution counters of a world.
///
/// They are diagnostics only: nothing in the engine depends on them. They are
/// updated by the execution loop and exposed read-only through `/dev/vmm`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WorldStats {
    /// `RUN` calls that reached the hardware.
    pub runs: u64,
    /// Exits handed to policy through the event queue.
    pub policy_exits: u64,
    /// Exits replayed in the kernel by the device model.
    pub emulated_exits: u64,
    /// Replayed I/O instructions (PIC ports, POST port).
    pub emulated_io: u64,
    /// Replayed MMIO accesses (APIC and I/O APIC pages).
    pub emulated_mmio: u64,
    /// Replayed MSR accesses (x2APIC window).
    pub emulated_msr: u64,
    /// Interrupts injected into the guest.
    pub injected_interrupts: u64,
    /// Times interrupt-window exiting was armed.
    pub windows_armed: u64,
    /// Guest time slices that expired (preemption timer).
    pub timer_exits: u64,
}

impl WorldStats {
    /// Adds another set of counters to this one.
    pub fn add(&mut self, other: &Self) {
        self.runs = self.runs.saturating_add(other.runs);
        self.policy_exits = self.policy_exits.saturating_add(other.policy_exits);
        self.emulated_exits = self.emulated_exits.saturating_add(other.emulated_exits);
        self.emulated_io = self.emulated_io.saturating_add(other.emulated_io);
        self.emulated_mmio = self.emulated_mmio.saturating_add(other.emulated_mmio);
        self.emulated_msr = self.emulated_msr.saturating_add(other.emulated_msr);
        self.injected_interrupts = self
            .injected_interrupts
            .saturating_add(other.injected_interrupts);
        self.windows_armed = self.windows_armed.saturating_add(other.windows_armed);
        self.timer_exits = self.timer_exits.saturating_add(other.timer_exits);
    }
}

/// Number of exit classes tracked by [`WorldTimingSnapshot`].
pub const TIMING_CLASS_COUNT: usize = WorldTiming::class_count();

/// Compact, `Copy` view of a world's cumulative timing aggregates.
///
/// Produced by the read-only `timing()` accessor. Latencies are expressed in
/// time-stamp counter cycles, as measured on the CPU that ran the vCPU; no
/// conversion to nanoseconds is done here, because the time-stamp counter
/// frequency is a property of the host and must be supplied by the reader.
///
/// Semantics:
/// - the histogram is **cumulative** for the lifetime of the world;
/// - `window` and `peak_window` are the counts of the current and peak
///   sliding windows of the global exit-rate meter, one slot per `run_vcpu`
///   invocation (one time slice);
/// - percentiles are conservative upper bounds of logarithmic buckets, never
///   lower than the exact percentile (see the `timing` module).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WorldTimingSnapshot {
    /// Number of exits recorded since the world was created.
    pub exits: u64,
    /// Mean latency of every recorded exit, in cycles (0 when `exits == 0`).
    pub mean_cycles: u64,
    /// 95th percentile upper bound of every recorded exit, in cycles.
    pub p95_cycles: u64,
    /// Smallest recorded exit latency, in cycles (0 when `exits == 0`).
    pub min_cycles: u64,
    /// Largest recorded exit latency, in cycles (0 when `exits == 0`).
    pub max_cycles: u64,
    /// Number of in-kernel device-model replays measured.
    pub handler_samples: u64,
    /// Mean device-model replay latency, in cycles (0 when no sample).
    pub handler_mean_cycles: u64,
    /// 95th percentile upper bound of the device-model replay latency.
    pub handler_p95_cycles: u64,
    /// Cumulative number of exits per class, indexed by
    /// [`WorldTiming::class_index`] (always `TIMING_CLASS_COUNT` entries).
    pub per_class: [u64; TIMING_CLASS_COUNT],
    /// Exits recorded in the current sliding window (all classes).
    pub window: u64,
    /// Highest sliding-window value observed (all classes).
    pub peak_window: u64,
}

/// Guest memory layer errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmError {
    /// Unknown world.
    Unknown,
    /// Invalid reservation (alignment, overlap, quota).
    Map(MapError),
    /// No more frames available.
    OutOfMemory,
    /// Second-level translation error.
    Translation(VcpuError),
    /// A guest is running or another memory mutation owns the world.
    Busy,
}

impl From<MapError> for VmError {
    fn from(value: MapError) -> Self {
        Self::Map(value)
    }
}

impl From<VcpuError> for VmError {
    fn from(value: VcpuError) -> Self {
        Self::Translation(value)
    }
}

/// Allocates a guest RAM frame (zeroed, non-movable, pinned).
fn alloc_guest_frame() -> Option<PhysFrame> {
    crate::sync::with_irqs_disabled(|token| {
        FrameAllocOptions::new()
            .purpose(FramePurpose::KernelData)
            .allocate(token)
            .ok()
    })
}

/// Frees a list of guest frames.
fn free_guest_frames(frames: Vec<PhysFrame>) {
    if frames.is_empty() {
        return;
    }
    crate::sync::with_irqs_disabled(|token| {
        for frame in frames {
            crate::memory::free_frame(token, frame);
        }
    });
}

/// Frames and large leaves owned by one `map` call.
struct GuestAllocation {
    frames: Vec<PhysFrame>,
    large_leaves: Vec<u64>,
}

/// Guest memory of a world.
pub struct WorldMemory {
    second_level: SecondLevelMemory,
    map: GuestMap,
    allocations: BTreeMap<u64, GuestAllocation>,
    aliases: BTreeMap<u64, u64>,
}

impl WorldMemory {
    /// Creates empty guest memory.
    pub fn new(quota_pages: u64) -> Result<Self, VmError> {
        Ok(Self {
            second_level: SecondLevelMemory::new()?,
            map: GuestMap::new(quota_pages),
            allocations: BTreeMap::new(),
            aliases: BTreeMap::new(),
        })
    }

    /// Reserved pages.
    pub fn pages(&self) -> u64 {
        self.map.pages()
    }

    /// Maps a GPA range into guest RAM (frames allocated and pinned).
    ///
    /// `memtype` must be `0` (write-back). Non-zero values are rejected until
    /// the syscall ABI defines their encoding unambiguously.
    ///
    /// # Granularity
    ///
    /// The range is split by [`memmap::plan_map`]: a 2 MiB-aligned middle is
    /// mapped with 2 MiB second-level leaves when the 512 newly allocated
    /// host frames are 2 MiB aligned and physically contiguous, while a
    /// partial head or tail stays on 4 KiB pages. A 2 MiB segment whose frames
    /// are not contiguous (fragmented allocator) falls back to 4 KiB pages for
    /// that segment, so correctness never depends on host contiguity.
    ///
    /// Large leaves reduce second-level table memory and TLB pressure; the
    /// fallback keeps the mapping usable when the allocator cannot provide a
    /// contiguous block.
    ///
    /// On failure, every mapping and every frame allocated during the call is
    /// undone: the world's memory stays consistent. Quota accounting is
    /// unchanged: a 2 MiB leaf still counts as 512 pages.
    pub fn map(
        &mut self,
        caps: &HwCaps,
        gpa: u64,
        len: u64,
        perms_bits: u32,
        memtype: u8,
    ) -> Result<u64, VmError> {
        // 1. Validate and reserve the request against the quota before
        //    allocating anything. Planning allocates one segment per 2 MiB of
        //    range, so the quota check must come first or a huge request would
        //    build a huge plan before being refused.
        if memtype != 0 {
            return Err(VmError::Map(MapError::InvalidRange));
        }
        let (_, plan) = self.map.reserve_with_plan(gpa, len, perms_bits, 0)?;
        let memtype = EptMemType::WriteBack;
        let decoded = perms_from_abi(perms_bits);
        let perms = MmuPerms {
            read: decoded.read,
            write: decoded.write,
            execute: decoded.execute,
        };
        let pages = len / PAGE_SIZE;
        let mut allocated: Vec<PhysFrame> = Vec::with_capacity(pages as usize);
        let mut large_leaves = Vec::new();
        // Installed mappings, in order: (gpa, len, is_2m_leaf).
        let mut installed: Vec<(u64, u64, bool)> = Vec::new();

        for segment in &plan {
            let frame_count = (segment.len / PAGE_SIZE) as usize;
            let first_frame = allocated.len();
            for _ in 0..frame_count {
                let Some(frame) = alloc_guest_frame() else {
                    self.rollback_mapping(&installed, allocated);
                    self.map.remove(gpa);
                    return Err(VmError::OutOfMemory);
                };
                allocated.push(frame);
            }

            if segment.is_large() {
                let hp_as: Vec<u64> = allocated[first_frame..]
                    .iter()
                    .map(|frame| frame.start_address.as_u64())
                    .collect();
                let base = hp_as.iter().copied().min().unwrap_or(0);
                if caps.ept_2mb && contiguous_2m_aligned(base, &hp_as) {
                    match self.second_level.root.map_2m_leaf_with_memtype(
                        &mut self.second_level.tables,
                        segment.gpa,
                        base,
                        perms,
                        memtype,
                    ) {
                        Ok(()) => {
                            installed.push((segment.gpa, segment.len, true));
                            large_leaves.push(segment.gpa);
                            continue;
                        }
                        Err(error) => {
                            self.rollback_mapping(&installed, allocated);
                            self.map.remove(gpa);
                            return Err(VmError::Translation(VcpuError::Translation(error)));
                        }
                    }
                }
                // Fragmented or unaligned host frames: fall through to 4 KiB
                // pages for this 2 MiB segment.
            }

            for index in 0..frame_count {
                let hpa = allocated[first_frame + index].start_address.as_u64();
                let page_gpa = segment.gpa + index as u64 * PAGE_SIZE;
                match self.second_level.root.map_4k_with_memtype(
                    &mut self.second_level.tables,
                    page_gpa,
                    hpa,
                    PAGE_SIZE,
                    perms,
                    memtype,
                ) {
                    Ok(()) => installed.push((page_gpa, PAGE_SIZE, false)),
                    Err(error) => {
                        self.rollback_mapping(&installed, allocated);
                        self.map.remove(gpa);
                        return Err(VmError::Translation(VcpuError::Translation(error)));
                    }
                }
            }
        }

        self.allocations.insert(
            gpa,
            GuestAllocation {
                frames: allocated,
                large_leaves,
            },
        );
        Ok(pages)
    }

    /// Maps a GPA range as an **alias** of already-mapped guest memory.
    ///
    /// The source pages are translated through the second-level tables and the
    /// destination GPA is mapped to the same host frames; no frame is
    /// allocated or freed. This is how the PC maps the BIOS ROM at both
    /// `0xC0000` and the top-of-4GiB alias (`0xFFFC0000`) that the reset
    /// vector and SeaBIOS' high code use.
    pub fn alias(
        &mut self,
        gpa: u64,
        source_gpa: u64,
        len: u64,
        perms_bits: u32,
    ) -> Result<u64, VmError> {
        if len == 0 || gpa % PAGE_SIZE != 0 || source_gpa % PAGE_SIZE != 0 || len % PAGE_SIZE != 0 {
            return Err(VmError::Map(crate::s9vm::memmap::MapError::InvalidRange));
        }
        self.map.reserve(gpa, len, perms_bits, 0)?;
        let decoded = perms_from_abi(perms_bits);
        let perms = MmuPerms {
            read: decoded.read,
            write: decoded.write,
            execute: decoded.execute,
        };
        let pages = len / PAGE_SIZE;
        let mut installed: Vec<u64> = Vec::with_capacity(pages as usize);
        for index in 0..pages {
            let source = source_gpa + index * PAGE_SIZE;
            let Some(hpa) = self.second_level.translate(source) else {
                self.rollback_alias(&installed, gpa);
                return Err(VmError::Map(crate::s9vm::memmap::MapError::InvalidRange));
            };
            let target = gpa + index * PAGE_SIZE;
            if let Err(error) = self.second_level.root.map_4k_with_memtype(
                &mut self.second_level.tables,
                target,
                hpa,
                PAGE_SIZE,
                perms,
                EptMemType::WriteBack,
            ) {
                self.rollback_alias(&installed, gpa);
                return Err(VmError::Translation(VcpuError::Translation(error)));
            }
            installed.push(target);
        }
        self.aliases.insert(gpa, len);
        Ok(pages)
    }

    /// Undoes an alias mapping without touching the source frames.
    fn rollback_alias(&mut self, installed: &[u64], gpa: u64) {
        for target in installed.iter().rev() {
            let _ = self.second_level.unmap_4k(*target);
        }
        self.map.remove(gpa);
    }

    /// Undoes installed mappings and frees every frame of a failed `map`.
    ///
    /// Mappings are torn down in reverse installation order; 2 MiB leaves use
    /// `unmap_2m`, 4 KiB pages use `unmap_4k`. The frame list is then returned
    /// to the allocator exactly once (it is moved in, so no double free is
    /// possible).
    fn rollback_mapping(&mut self, installed: &[(u64, u64, bool)], frames: Vec<PhysFrame>) {
        for &(segment_gpa, segment_len, is_large) in installed.iter().rev() {
            if is_large {
                let _ = self
                    .second_level
                    .root
                    .unmap_2m(&mut self.second_level.tables, segment_gpa);
            } else {
                let page_count = segment_len / PAGE_SIZE;
                for index in 0..page_count {
                    let _ = self.second_level.unmap_4k(segment_gpa + index * PAGE_SIZE);
                }
            }
        }
        free_guest_frames(frames);
    }

    /// True when every page of `[gpa, gpa + len)` is mapped.
    pub fn range_mapped(&self, gpa: u64, len: u64) -> bool {
        if len == 0 || gpa % PAGE_SIZE != 0 || len % PAGE_SIZE != 0 {
            return false;
        }
        let Some(end) = gpa.checked_add(len) else {
            return false;
        };
        if end > MAX_GPA {
            return false;
        }
        (0..len)
            .step_by(PAGE_SIZE as usize)
            .all(|offset| self.second_level.translate(gpa + offset as u64).is_some())
    }

    /// Removes one mapping created by [`Self::map`] or [`Self::alias`].
    ///
    /// The range must start at the exact reservation base. This is used for
    /// loader rollback; normal mappings live until world destruction.
    pub fn unmap_mapping(&mut self, gpa: u64) -> bool {
        if let Some(allocation) = self.allocations.remove(&gpa) {
            for leaf in allocation.large_leaves {
                let _ = self
                    .second_level
                    .root
                    .unmap_2m(&mut self.second_level.tables, leaf);
            }
            let pages = allocation.frames.len() as u64;
            for index in 0..pages {
                let _ = self.second_level.unmap_4k(gpa + index * PAGE_SIZE);
            }
            self.map.remove(gpa);
            free_guest_frames(allocation.frames);
            return true;
        }
        let Some(len) = self.aliases.remove(&gpa) else {
            return false;
        };
        for index in 0..len / PAGE_SIZE {
            let _ = self.second_level.unmap_4k(gpa + index * PAGE_SIZE);
        }
        self.map.remove(gpa);
        true
    }

    /// Translates a GPA (diagnostic).
    pub fn translate(&self, gpa: u64) -> Option<u64> {
        self.second_level.translate(gpa)
    }

    /// Collects the guest-physical ranges dirtied by guest writes since the
    /// last clear, merging adjacent leaves, and optionally clears the dirty
    /// bits.
    pub fn dirty_ranges(&mut self, clear: bool) -> Vec<DirtyRange> {
        let mut ranges: Vec<DirtyRange> = Vec::new();
        let root = &self.second_level.root;
        let tables = &mut self.second_level.tables;
        root.take_dirty(tables, clear, &mut |gpa, len| {
            if let Some(last) = ranges.last_mut() {
                if last.gpa.saturating_add(last.len) == gpa {
                    last.len = last.len.saturating_add(len);
                    return;
                }
            }
            ranges.push(DirtyRange { gpa, len });
        });
        ranges
    }

    /// Reserved guest-physical ranges, in address order.
    pub fn regions(&self) -> impl Iterator<Item = &crate::s9vm::memmap::Region> {
        self.map.regions()
    }

    /// Value of the translation pointer (EPTP) for the control block.
    pub fn second_level_pointer(&self, caps: &HwCaps) -> u64 {
        self.second_level.pointer(caps)
    }

    /// Frees the translation tables, then the guest frames.
    pub fn destroy(mut self) {
        self.aliases.clear();
        let allocations = core::mem::take(&mut self.allocations);
        self.map.clear();
        self.second_level.destroy();
        for allocation in allocations.into_values() {
            free_guest_frames(allocation.frames);
        }
    }
}

/// Mutable state shared by every vCPU of a world.
///
/// The lock is never held across a guest entry. It serializes device-model
/// exit replication and publishes counters/queues without the take/put races
/// of the former registry-owned aggregate.
struct WorldRuntime {
    machine: Machine,
    machine_checked_out: bool,
    stats: WorldStats,
    timing: WorldTiming,
    handler_timing: ExitLatencyHistogram,
    exits: ExitQueue,
    pending_console_input: Vec<u8>,
    pending_serial_input: Vec<u8>,
    console_output: Vec<u8>,
    pending_frames: Vec<Vec<u8>>,
    network_output: Vec<Vec<u8>>,
    network_output_bytes: usize,
    /// Text-mode display shadow and dirty-rectangle model.
    display: DisplayModel,
    /// Bounded host input events waiting for the device model.
    display_input: Vec<VmmDisplayInputEvent>,
    /// Key codes currently pressed by the display console (for RELEASE_ALL).
    display_pressed: Vec<u16>,
    /// Pointer button mask last injected (bits 0/1/2 = left/right/middle).
    display_buttons: u8,
    /// Waiters blocked in `SYS_VMM_IRQ_WAIT` on this world's exit queue.
    exit_wait: Arc<WaitQueue>,
}

impl WorldRuntime {
    fn new() -> Self {
        Self {
            machine: Machine::new(),
            machine_checked_out: false,
            stats: WorldStats::default(),
            timing: WorldTiming::default(),
            handler_timing: ExitLatencyHistogram::default(),
            exits: ExitQueue::default(),
            pending_console_input: Vec::new(),
            pending_serial_input: Vec::new(),
            console_output: Vec::new(),
            pending_frames: Vec::new(),
            network_output: Vec::new(),
            network_output_bytes: 0,
            display: DisplayModel::new_text(VGA_TEXT_COLS, VGA_TEXT_ROWS),
            display_input: Vec::new(),
            display_pressed: Vec::new(),
            display_buttons: 0,
            exit_wait: Arc::new(WaitQueue::new()),
        }
    }
}

/// Per-device IOMMU domain and the exact leaves installed for that device.
struct DeviceIommuState {
    domain: DomainId,
    segments: BTreeMap<u64, HostIommuSegment>,
    generation: u64,
}

/// Registered world: public record + lazy guest memory + logical vCPUs.
struct World {
    record: WorldRecord,
    memory: Option<WorldMemory>,
    vcpus: Vec<VcpuSlot>,
    /// Shared APIC objects, in the same order as `vcpus`.
    apics: Arc<Vec<Arc<SpinLock<LocalApic>>>>,
    /// Destruction in progress: any new operation is refused and the vCPU
    /// tasks are stopped before the memory is freed.
    closing: bool,
    /// Paused world: `RUN`s are refused (`Paused`) until resumed.
    paused: bool,
    /// Lock-free pause/shutdown observation by running vCPUs.
    control: Arc<AtomicU8>,
    /// A memory mutation or IOMMU map currently owns `memory`.
    memory_busy: bool,
    /// A host IOMMU operation is in progress outside `WORLDS`.
    iommu_busy: bool,
    /// Number of vCPUs between RUN admission and registry put-back.
    active_runs: usize,
    /// Incremented after each committed guest-memory mutation.
    memory_generation: u64,
    runtime: Arc<SpinLock<WorldRuntime>>,
    /// Guest modules/initrd ranges (bounded, insertion order).
    modules: Vec<GuestModule>,
    /// Guest command line (NUL padded; `cmdline_len` is authoritative).
    cmdline: [u8; CMDLINE_MAX],
    /// Number of valid bytes in `cmdline`.
    cmdline_len: usize,
    /// Exact ACPI image base and length published to boot parameters.
    acpi_base: u64,
    acpi_len: u64,
    /// Device translation model of this world (IOMMU).
    iommu: IommuModel,
    /// One isolated software domain per PCI function.
    iommu_devices: BTreeMap<u32, DeviceIommuState>,
    iommu_generation: u64,
    /// Guest SMP bring-up state (LAPIC ids, INIT/SIPI sequencing).
    smp: SmpController,
    /// Active cold migration phase (blocks admissions/operations).
    migration: MigrationPhase,
    /// Migration session id bound to the `VmmMigration` capability.
    migration_session: u64,
    /// Source stream or target reassembly buffer.
    migration_buffer: Vec<u8>,
    /// True once the source snapshot has been prepared and may be read.
    migration_prepared: bool,
    /// Guest ranges pinned for out-of-lock migration copies.
    migration_pins: MemoryPins,
    /// Bytes transferred through the migration stream.
    migration_transferred: u64,
    /// Total stream size (kept after buffer cleanup).
    migration_total_bytes: u64,
    /// Stream checksum (kept after buffer cleanup).
    migration_checksum: u32,
    paused_before_migration: bool,
    state_before_migration: u32,
}

impl World {
    fn insert_vcpu(&mut self, slot: VcpuSlot) {
        let apic = Arc::clone(&slot.apic);
        self.record.vcpu_count = (self.vcpus.len() + 1) as u32;
        Arc::make_mut(&mut self.apics).push(apic);
        self.vcpus.push(slot);
        self.refresh_smp();
    }

    fn remove_vcpu_at(&mut self, index: usize) {
        let slot = self.vcpus.remove(index);
        if let Some(apic_index) = self
            .apics
            .iter()
            .position(|apic| Arc::ptr_eq(apic, &slot.apic))
        {
            Arc::make_mut(&mut self.apics).remove(apic_index);
        }
        self.record.vcpu_count = self.vcpus.len() as u32;
        self.refresh_smp();
    }

    /// Rebuilds the SMP controller LAPIC-id table from the current vCPUs.
    fn refresh_smp(&mut self) {
        let ids: Vec<u8> = self.vcpus.iter().map(|slot| slot.apic_id as u8).collect();
        let hz = crate::s9vm::tsc::get()
            .map(|frequency| frequency.hz())
            .unwrap_or(DEFAULT_TSC_HZ);
        self.smp = SmpController::with_lapic_ids(hz, &ids);
    }
}

/// One guest module/initrd range recorded for the boot-parameter block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GuestModule {
    /// Guest-physical base address.
    pub base: u64,
    /// Length in bytes.
    pub len: u64,
}

/// Logical vCPU: opaque identifier, APIC id and ABI register block.
///
/// The hardware context (control block, host stack, guest state) is created at
/// execution time, not at logical creation time: a world can be configured
/// (memory, vCPUs, registers) before the hardware is activated.
///
/// ADR-4 model: each vCPU is driven by a dedicated **kernel task**
/// ([`VcpuSlot::task`]). The task waits for a `RUN` request, runs the guest
/// until the next policy exit, queues the event, then waits again. The kernel
/// thus guarantees that a guest never runs on the syscall caller's stack.
pub struct VcpuSlot {
    /// Opaque identifier of the vCPU.
    pub id: u64,
    /// Guest APIC identifier.
    pub apic_id: u32,
    /// ABI register block.
    pub regs: VmmRegs,
    /// Complete guest CPU state when it differs from `from_abi_regs(&regs)`.
    guest: Option<GuestState>,
    /// Hardware context (created on the first `RUN`).
    hardware: Option<HwVcpu>,
    /// Snapshot MSR/FPU state waiting for the next hardware context.
    pending_cpu: Option<(MsrStateSnapshot, FpuStateSnapshot)>,
    /// Guest local APIC (architectural state, MMIO page and x2APIC MSR).
    apic: Arc<SpinLock<LocalApic>>,
    /// NMI pending injection at the next `RUN`.
    pending_nmi: bool,
    /// Direction and width of the I/O exit awaiting `complete_exit`.
    pending_io: Option<(bool, u8)>,
    /// An INIT IPI is pending for this vCPU (applied at the next safe point).
    smp_init_pending: bool,
    /// A STARTUP IPI vector is pending for this vCPU.
    smp_startup_pending: Option<u8>,
    /// Per-vCPU APICv state (virtual-APIC page, posted-interrupt descriptor).
    apicv: Apicv,
    /// Autonomous AP scheduling state (STARTUP -> run loop, HLT parking).
    auto_sched: AutoSched,
    /// Opt-in hardware APICv activation for this vCPU.
    apicv_hw: bool,
    /// Guest TSC offset added by hardware (`TSC_OFFSET`).
    tsc_offset: u64,
    /// Lock-free per-vCPU shutdown observation by the RUN loop.
    stop: Arc<AtomicBool>,
    /// Kernel task driving this vCPU (created with the vCPU).
    task: Option<TaskId>,
    /// Task creation is in progress; destruction must wait for publication.
    creating: bool,
    /// A `RUN` has been requested and has not been taken into account yet.
    run_requested: bool,
    /// A `RUN` is in flight: a single caller at a time.
    run_in_flight: bool,
    /// The last requested `RUN` is finished.
    run_done: bool,
    /// The vCPU task is currently inside `execute_one_run` (guest mode).
    in_guest: bool,
    /// Number of `RUN`s executed by this vCPU task.
    runs: u64,
    /// Result of the last `RUN` (valid when `run_done`).
    run_result: Option<Result<(), RunError>>,
    /// Shutdown requested (vCPU or world destruction).
    shutdown: bool,
    /// The kernel task has finished and its hardware resources are unloaded.
    exited: bool,
    /// Wake-up of the vCPU task on a `RUN` request (or shutdown).
    run_wait: Arc<WaitQueue>,
    /// Wake-up of callers blocked on the end of a `RUN` or on a shutdown.
    done_wait: Arc<WaitQueue>,
    /// Soft CPU affinity mask applied to the vCPU kernel task (0 = any).
    affinity_mask: u64,
}

/// Global world registry.
/// Registry type: worlds are **boxed** so that creating or destroying one does
/// not move the (large) World value through the kernel stack. The early
/// bootstrap runs on an 8 KiB stack; a stack-sized move there is a page fault.
type WorldMap = BTreeMap<u64, Box<World>>;

static WORLDS: SpinLock<WorldMap> = SpinLock::new(BTreeMap::new());
/// Next identifier (1 = first world; 0 is reserved for the global summary).
static NEXT_ID: AtomicU64 = AtomicU64::new(1);
/// Next migration session identifier.
static NEXT_MIGRATION_SESSION: AtomicU64 = AtomicU64::new(1);
/// Whether per-exit latency histograms are recorded (boot option
/// `s9vm.timing=0` disables them).
static TIMING_ENABLED: AtomicBool = AtomicBool::new(true);

/// Enables or disables per-exit latency histograms.
pub fn set_timing_enabled(enabled: bool) {
    TIMING_ENABLED.store(enabled, Ordering::Release);
}

/// True when per-exit latency histograms are recorded.
pub fn timing_enabled() -> bool {
    TIMING_ENABLED.load(Ordering::Acquire)
}

/// Creates a world. Returns `None` if the registry is full or if the name is
/// empty.
pub fn create(name: &[u8], silo_id: u32) -> Option<WorldRecord> {
    if name.is_empty() || name.len() > NAME_MAX {
        return None;
    }
    let mut worlds = WORLDS.lock();
    if worlds.len() >= MAX_WORLDS {
        return None;
    }
    let mut id = NEXT_ID.fetch_add(1, Ordering::AcqRel);
    while id == 0 || worlds.contains_key(&id) {
        id = NEXT_ID.fetch_add(1, Ordering::AcqRel);
    }
    let record = WorldRecord::new(id, name, silo_id);
    worlds.insert(
        id,
        Box::new(World {
            record,
            memory: None,
            vcpus: Vec::new(),
            apics: Arc::new(Vec::new()),
            closing: false,
            paused: false,
            control: Arc::new(AtomicU8::new(0)),
            memory_busy: false,
            iommu_busy: false,
            active_runs: 0,
            memory_generation: 0,
            runtime: Arc::new(SpinLock::new(WorldRuntime::new())),
            modules: Vec::new(),
            cmdline: [0u8; CMDLINE_MAX],
            cmdline_len: 0,
            acpi_base: 0,
            acpi_len: 0,
            iommu: IommuModel::new(),
            iommu_devices: BTreeMap::new(),
            iommu_generation: 0,
            smp: SmpController::new(DEFAULT_TSC_HZ),
            migration: MigrationPhase::None,
            migration_session: 0,
            migration_buffer: Vec::new(),
            migration_prepared: false,
            migration_pins: MemoryPins::new(),
            migration_transferred: 0,
            migration_total_bytes: 0,
            migration_checksum: 0,
            paused_before_migration: false,
            state_before_migration: strat9_abi::vmm::state::CREATED,
        }),
    );
    Some(record)
}

/// Destroys a world and frees its guest memory.
///
/// The vCPU tasks are stopped and joined **before** the memory is freed: a
/// task still in flight could otherwise dereference the world's second-level
/// tables. A later call may resume a close that previously timed out;
/// concurrent teardown is serialized by `IOMMU_OP_LOCK`. Acquisition sleeps
/// when contended, and destroy intentionally holds the guard across quiescence
/// and vCPU-exit waits.
///
/// The runtime aggregate is dropped with the world after every vCPU task has
/// exited; snapshots are copied while holding its lock.
pub fn destroy(id: u64) -> Option<WorldRecord> {
    destroy_inner(id, None)
}

/// Destroys a world, waiting at most `timeout_ns` for its vCPU tasks.
///
/// Returns `None` when the world does not exist or when a vCPU task did not
/// finish within the budget. A later bounded call may resume a timed-out close.
/// In the timeout case the world
/// stays in the registry with `closing` set, so its memory is not freed while a
/// task could still reference it; the caller should treat that as a defect and
/// report it.
pub fn destroy_timeout(id: u64, timeout_ns: u64) -> Option<WorldRecord> {
    destroy_inner(id, Some(timeout_ns))
}

fn destroy_inner(id: u64, timeout_ns: Option<u64>) -> Option<WorldRecord> {
    // Serialize teardown with IOMMU map/unmap. Contended acquisition sleeps,
    // and the guard intentionally remains held across the waits below. The only
    // nested lifecycle order is VMM_LIFECYCLE -> IOMMU_OP_LOCK; never reverse it.
    // The registry lock is never held while waiting for guest tasks.
    let _iommu_ops = crate::sync::lock_mutex(&IOMMU_OP_LOCK);
    let deadline = timeout_ns.map(|timeout_ns| now_ns().saturating_add(timeout_ns));
    // 1. Marks the world closed and wakes all vCPU tasks.
    let mut wakers: Vec<Arc<WaitQueue>> = Vec::new();
    {
        let mut worlds = WORLDS.lock();
        let world = worlds.get_mut(&id)?;
        if world.migration.blocks_lifecycle() {
            return None;
        }
        world.closing = true;
        world.control.fetch_or(WORLD_CLOSING, Ordering::Release);
        wakers.push(Arc::clone(&world.runtime.lock().exit_wait));
        for slot in world.vcpus.iter_mut() {
            slot.shutdown = true;
            slot.stop.store(true, Ordering::Release);
            wakers.push(Arc::clone(&slot.run_wait));
            wakers.push(Arc::clone(&slot.done_wait));
        }
    }
    for waiter in wakers {
        waiter.wake_all();
    }

    // 2. A memory/IOMMU operation or vCPU task creation may still be outside
    //    the registry. It observes `closing`, rolls back/frees its private
    //    state and clears the busy flag before teardown can continue.
    if !wait_world_quiescent(id, deadline) {
        return None;
    }

    // 3. Collect tasks only after creation has published them, then join with
    //    one overall deadline rather than a fresh budget per vCPU.
    let to_join: Vec<u64> = {
        let worlds = WORLDS.lock();
        let world = worlds.get(&id)?;
        world
            .vcpus
            .iter()
            .filter(|slot| slot.task.is_some())
            .map(|slot| slot.id)
            .collect()
    };
    for vcpu in to_join {
        let exited = match deadline {
            Some(deadline) => wait_vcpu_exited_until(vcpu, deadline),
            None => {
                wait_vcpu_exited(vcpu);
                true
            }
        };
        if !exited {
            log::warn!(
                "[s9vm] destroy: vCPU task {} did not exit before the deadline; world {} kept closing",
                vcpu,
                id
            );
            return None;
        }
    }
    // 4. Removes the world and frees the guest memory.
    let mut world = {
        let mut worlds = WORLDS.lock();
        worlds.remove(&id)?
    };
    release_host_iommu_domains(id);
    release_iommu_reservations(id);
    world.iommu.destroy();
    if let Some(memory) = world.memory.take() {
        memory.destroy();
    }
    Some(world.record)
}

/// Finds a world and the index of a vCPU in that world.
fn locate_slot(worlds: &mut WorldMap, vcpu_id: u64) -> Option<(&mut World, usize)> {
    for world in worlds.values_mut() {
        if let Some(index) = world.vcpus.iter().position(|slot| slot.id == vcpu_id) {
            return Some((world, index));
        }
    }
    None
}

/// Waits for in-progress memory/IOMMU operations and vCPU task publication.
fn wait_world_quiescent(world_id: u64, deadline: Option<u64>) -> bool {
    loop {
        {
            let worlds = WORLDS.lock();
            let Some(world) = worlds.get(&world_id) else {
                return true;
            };
            if !world.memory_busy
                && !world.iommu_busy
                && !world.runtime.lock().machine_checked_out
                && world.active_runs == 0
                && !world.vcpus.iter().any(|slot| slot.creating)
            {
                return true;
            }
        }
        if deadline.is_some_and(|deadline| now_ns() >= deadline) {
            return false;
        }
        sleep_current_task_ticks(1);
    }
}

/// Waits for a vCPU task to exit before an absolute tick deadline.
fn wait_vcpu_exited_until(vcpu_id: u64, deadline: u64) -> bool {
    loop {
        {
            let mut worlds = WORLDS.lock();
            let Some((world, index)) = locate_slot(&mut worlds, vcpu_id) else {
                return true;
            };
            let slot = &world.vcpus[index];
            if slot.exited || slot.task.is_none() {
                return true;
            }
        }
        if now_ns() >= deadline {
            return false;
        }
        sleep_current_task_ticks(1);
    }
}

/// Waits for a vCPU's kernel task to finish (or for the vCPU to disappear from
/// the registry).
fn wait_vcpu_exited(vcpu_id: u64) {
    loop {
        let waiters = {
            let mut worlds = WORLDS.lock();
            let Some((world, index)) = locate_slot(&mut worlds, vcpu_id) else {
                return;
            };
            let slot = &world.vcpus[index];
            if slot.exited || slot.task.is_none() {
                return;
            }
            Arc::clone(&slot.done_wait)
        };
        waiters.wait_until(|| {
            let mut worlds = WORLDS.lock();
            match locate_slot(&mut worlds, vcpu_id) {
                Some((world, index)) if !world.vcpus[index].exited => None,
                _ => Some(()),
            }
        });
    }
}

/// Removes a vCPU from the registry without waiting for a task.
fn remove_vcpu(vcpu_id: u64) -> bool {
    let mut worlds = WORLDS.lock();
    for world in worlds.values_mut() {
        if let Some(index) = world.vcpus.iter().position(|slot| slot.id == vcpu_id) {
            world.remove_vcpu_at(index);
            return true;
        }
    }
    false
}

/// Creates the registry entry of a vCPU.
fn new_vcpu_slot(id: u64, apic_id: u32) -> VcpuSlot {
    let regs = strat9_abi::vmm::VmmRegs {
        abi_version: strat9_abi::vmm::VMM_ABI_VERSION,
        ..Default::default()
    };
    VcpuSlot {
        id,
        apic_id,
        regs,
        guest: None,
        hardware: None,
        pending_cpu: None,
        apic: Arc::new(SpinLock::new(LocalApic::new(apic_id))),
        pending_nmi: false,
        pending_io: None,
        smp_init_pending: false,
        smp_startup_pending: None,
        apicv: Apicv::new(apic_id as u8),
        auto_sched: AutoSched::disabled(),
        apicv_hw: false,
        tsc_offset: 0,
        stop: Arc::new(AtomicBool::new(false)),
        task: None,
        creating: false,
        run_requested: false,
        run_in_flight: false,
        run_done: false,
        in_guest: false,
        runs: 0,
        run_result: None,
        shutdown: false,
        exited: false,
        run_wait: Arc::new(WaitQueue::new()),
        done_wait: Arc::new(WaitQueue::new()),
        affinity_mask: 0,
    }
}

/// Sets the soft CPU affinity mask of a vCPU task.
///
/// `mask == 0` removes the preference. Bits above the maximum CPU index are
/// ignored by the scheduler. The mask is remembered on the vCPU slot so a
/// later task (re)creation would inherit it.
pub fn set_vcpu_affinity(vcpu_id: u64, mask: u64) -> Result<(), VcpuRegistryError> {
    let task_id = {
        let mut worlds = WORLDS.lock();
        let Some((world, index)) = locate_slot(&mut worlds, vcpu_id) else {
            return Err(VcpuRegistryError::Unknown);
        };
        if world.closing || world.vcpus[index].shutdown {
            return Err(VcpuRegistryError::Unknown);
        }
        if migration_blocks_mutations(world) {
            return Err(VcpuRegistryError::Busy);
        }
        world.vcpus[index].affinity_mask = mask;
        world.vcpus[index].task
    };
    if let Some(task_id) = task_id {
        let task =
            crate::process::get_task_by_id(task_id).ok_or(VcpuRegistryError::Unknown)?;
        task.affinity_mask.store(mask, Ordering::Relaxed);
    }
    Ok(())
}

/// Returns a record.
pub fn get(id: u64) -> Option<WorldRecord> {
    WORLDS.lock().get(&id).map(|world| world.record)
}

/// Lists the worlds (identifier order).
pub fn list() -> Vec<WorldRecord> {
    WORLDS.lock().values().map(|world| world.record).collect()
}

/// Logs an engine snapshot (kernel diagnostic).
pub fn debug_dump() {
    let worlds = list();
    log::info!(
        "[s9vm] debug: {} world(s), {} active CPU(s)",
        worlds.len(),
        crate::s9vm::active_cpu_count()
    );
    for world in worlds {
        let name = core::str::from_utf8(world.name_slice()).unwrap_or("<non-utf8>");
        log::info!(
            "[s9vm] debug: world {} name={} silo={} state={} vcpus={} pages={}",
            world.id,
            name,
            world.silo_id,
            world.state,
            world.vcpu_count,
            world.mapped_pages
        );
        let worlds = WORLDS.lock();
        if let Some(entry) = worlds.get(&world.id) {
            let runtime = entry.runtime.lock();
            log::info!(
                "[s9vm] debug:   irqchip pic(imr={:#x}, irr={:#x}, isr={:#x}) ioapic(id={})",
                runtime.machine.devices().pic.master().mask(),
                runtime.machine.devices().pic.master().irr(),
                runtime.machine.devices().pic.master().isr(),
                runtime.machine.devices().ioapic.apic_id()
            );
            for slot in &entry.vcpus {
                let apic = slot.apic.lock();
                log::info!(
                    "[s9vm] debug:   vcpu {} apic={} tpr={} irr={} isr={} irq={:?} nmi={} task={:?}",
                    slot.id,
                    apic.apic_id(),
                    apic.tpr(),
                    apic.has_pending(),
                    apic.in_service(),
                    apic.pending_vector(),
                    slot.pending_nmi,
                    slot.task
                );
            }
        }
    }
}

/// Number of worlds.
pub fn count() -> usize {
    WORLDS.lock().len()
}

/// Updates a world's state. Returns `false` if the world is unknown.
pub fn set_state(id: u64, state: u32) -> bool {
    let mut worlds = WORLDS.lock();
    match worlds.get_mut(&id) {
        Some(world) => {
            world.record.state = state;
            true
        }
        None => false,
    }
}

/// Updates a world's vCPU count.
pub fn set_vcpu_count(id: u64, count: u32) -> bool {
    let mut worlds = WORLDS.lock();
    match worlds.get_mut(&id) {
        Some(world) if !migration_blocks_mutations(world) => {
            world.record.vcpu_count = count;
            true
        }
        _ => false,
    }
}

/// Runs one guest-memory mutation with exclusive ownership of `memory`.
///
/// Frame allocation and copying happen outside `WORLDS`. RUN admission checks
/// `memory_busy`/`active_runs`, so a mutation can never race a guest or lose a
/// concurrent mapper's `WorldMemory` through a take/put race.
/// Refuses mutation while closing, migrating, or while a RUN/memory op owns the world.
fn ensure_mutable(world: &World) -> Result<(), VmError> {
    if world.closing {
        return Err(VmError::Unknown);
    }
    if migration_blocks_mutations(world) || world.memory_busy || world.active_runs != 0 {
        return Err(VmError::Busy);
    }
    Ok(())
}

fn migration_blocks_mutations(world: &World) -> bool {
    world.migration.blocks_mutations()
}

fn vcpu_run_waiters(world: &World) -> Vec<Arc<WaitQueue>> {
    world
        .vcpus
        .iter()
        .map(|slot| Arc::clone(&slot.run_wait))
        .collect()
}

fn wake_waiters(waiters: Vec<Arc<WaitQueue>>) {
    for waiter in waiters {
        waiter.wake_all();
    }
}

fn with_world_memory<R>(
    id: u64,
    caps: &HwCaps,
    mutate: impl FnOnce(&mut WorldMemory) -> Result<R, VmError>,
) -> Result<R, VmError> {
    let existing = {
        let mut worlds = WORLDS.lock();
        let world = worlds.get_mut(&id).ok_or(VmError::Unknown)?;
        ensure_mutable(world)?;
        world.memory_busy = true;
        world.memory.take()
    };
    let mut memory = match existing {
        Some(memory) => memory,
        None => match WorldMemory::new(DEFAULT_QUOTA_PAGES) {
            Ok(memory) => memory,
            Err(error) => {
                clear_memory_busy(id);
                return Err(error);
            }
        },
    };
    let result = mutate(&mut memory);
    let success = result.is_ok();
    let pages = memory.pages();
    let mut wakes = Vec::new();
    let invalidate = {
        let mut worlds = WORLDS.lock();
        match worlds.get_mut(&id) {
            Some(world) if !world.closing => {
                world.memory_busy = false;
                world.record.mapped_pages = pages;
                world.memory = Some(memory);
                wakes = vcpu_run_waiters(world);
                if success {
                    world.memory_generation = world.memory_generation.saturating_add(1);
                    // The mappings of the world changed: every vCPU of the
                    // world must drop its cached translations before its next
                    // entry. On AMD-V this bumps the flush generation of the
                    // ASID (the TLB is tagged by ASID); VT-x vCPUs compare the
                    // world epoch and their last CPU and issue INVEPT on change.
                    for slot in world.vcpus.iter_mut() {
                        if let Some(hardware) = slot.hardware.as_mut() {
                            hardware.flush_second_level();
                        }
                    }
                }
                success
            }
            Some(world) => {
                world.memory_busy = false;
                wakes = vcpu_run_waiters(world);
                drop(worlds);
                wake_waiters(wakes);
                memory.destroy();
                return Err(VmError::Unknown);
            }
            None => {
                drop(worlds);
                memory.destroy();
                return Err(VmError::Unknown);
            }
        }
    };
    wake_waiters(wakes);
    if invalidate && caps.invept && crate::s9vm::active_cpu_count() > 0 {
        // INVEPT is local to the issuing CPU; other CPUs observe the new
        // world epoch and invalidate before their next entry.
        unsafe {
            crate::s9vm::control::invalidate_second_level_all();
        }
    }
    result
}

fn clear_memory_busy(id: u64) {
    let mut worlds = WORLDS.lock();
    let wakes = match worlds.get_mut(&id) {
        Some(world) => {
            world.memory_busy = false;
            vcpu_run_waiters(world)
        }
        None => Vec::new(),
    };
    drop(worlds);
    wake_waiters(wakes);
}

/// Maps guest memory into a world.
pub fn map_memory(
    id: u64,
    caps: &HwCaps,
    gpa: u64,
    len: u64,
    perms_bits: u32,
    memtype: u8,
) -> Result<u64, VmError> {
    with_world_memory(id, caps, |memory| {
        memory.map(caps, gpa, len, perms_bits, memtype)
    })
}

/// Maps the fixed VBE linear framebuffer window (`vbe::LFB_BASE`,
/// `vbe::MAX_LFB_BYTES`) into a world's guest memory as read/write.
///
/// The mapping is idempotent: when `LFB_BASE` already translates, nothing is
/// allocated and `Ok(())` is returned. It refuses with `VmError::Busy` while
/// the world is running (`active_runs != 0`) or another mutation owns memory.
///
/// The boot/daemon path (phase 0) must call this before `START` so a BIOS/VBE
/// guest can program and draw into the fixed LFB; this function does not
/// change any ABI.
pub fn map_display_lfb(world_id: u64) -> Result<(), VmError> {
    let caps = crate::s9vm::detect().unwrap_or_default();
    with_world_memory(world_id, &caps, |memory| {
        if memory.translate(LFB_BASE as u64).is_some() {
            return Ok(());
        }
        memory
            .map(
                &caps,
                LFB_BASE as u64,
                MAX_LFB_BYTES as u64,
                0x3,
                0,
            )
            .map(|_| ())
    })
}

/// Maps a GPA range as an alias of an existing range in a world.
///
/// Frames are shared with the source range: no allocation and no extra free.
pub fn alias_memory(
    id: u64,
    gpa: u64,
    source_gpa: u64,
    len: u64,
    perms_bits: u32,
) -> Result<u64, VmError> {
    let caps = crate::s9vm::detect().unwrap_or_default();
    with_world_memory(id, &caps, |memory| {
        memory.alias(gpa, source_gpa, len, perms_bits)
    })
}

/// One guest-physical range marked dirty by guest writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirtyRange {
    /// Guest-physical start address (leaf-aligned).
    pub gpa: u64,
    /// Length of the range in bytes.
    pub len: u64,
}

/// Dirty-page log of a world and whether hardware A/D tracking is active.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirtyLog {
    pub supported: bool,
    pub ranges: Vec<DirtyRange>,
}

/// Reads the dirty-page log of a world.
///
/// When `clear` is true the dirty bits are cleared and the second-level
/// translations are invalidated so later guest writes set them again. The
/// hardware A/D tracking requires Intel EPT with the accessed/dirty
/// capability; other backends report `supported = false` with an empty list.
pub fn dirty_log(world_id: u64, clear: bool) -> Result<DirtyLog, VmError> {
    let caps = crate::s9vm::detect().unwrap_or_default();
    with_world_memory(world_id, &caps, |memory| {
        let supported = caps.ept_ad
            && memory.second_level.root.format() == crate::s9vm::mmu::Format::Ept;
        if !supported {
            return Ok(DirtyLog {
                supported: false,
                ranges: Vec::new(),
            });
        }
        Ok(DirtyLog {
            supported: true,
            ranges: memory.dirty_ranges(clear),
        })
    })
}

/// A guest image loaded into a world's guest memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoadedImage {
    /// Guest-physical entry point, relocated to the load base.
    pub entry: u64,
    /// Guest-physical base address where the image was loaded.
    pub image_base: u64,
    /// Lowest guest-physical address covered by the image (inclusive).
    pub span_min: u64,
    /// Highest guest-physical address covered by the image (exclusive).
    pub span_max: u64,
}

impl LoadedImage {
    /// Number of guest pages in the image span, holes included.
    pub const fn span_pages(&self) -> u64 {
        (self.span_max - self.span_min) / PAGE_SIZE
    }
}

/// Loads an ELF64 guest image into a world's guest memory.
///
/// The image is parsed and validated by [`Image::parse`]; every `PT_LOAD`
/// segment is then mapped through [`map_memory`] with its ELF permissions and
/// default write-back memory type. The file-backed prefix of each segment is
/// copied page by page into the pinned frames (GPA -> HPA -> HHDM) and the
/// remaining bytes (BSS) are zeroed. Nothing is executed: the policy layer
/// decides the initial registers.
///
/// `load_base_gpa` is the guest-physical address of the image base
/// ([`Image::base_vaddr`]) and must be 4 KiB aligned; the image virtual
/// addresses are relocated by the same delta. Mapping and copying are one
/// transaction: any failure unmaps and frees every segment installed by this
/// call. A malformed image is rejected before any mapping.
pub fn load_image(
    world_id: u64,
    caps: &HwCaps,
    image_bytes: &[u8],
    load_base_gpa: u64,
) -> Result<LoadedImage, VmError> {
    let image = Image::parse(image_bytes).map_err(|error| {
        log::warn!("[s9vm] guest image rejected ({:?})", error);
        VmError::Map(MapError::InvalidRange)
    })?;
    if load_base_gpa % PAGE_SIZE != 0 {
        return Err(VmError::Map(MapError::InvalidRange));
    }
    let (span_min, span_max) = image
        .load_span(load_base_gpa)
        .filter(|(_, end)| *end <= MAX_GPA)
        .ok_or(VmError::Map(MapError::InvalidRange))?;
    let entry = image
        .entry_gpa(load_base_gpa)
        .ok_or(VmError::Map(MapError::InvalidRange))?;
    if !image.entry_is_mapped() {
        log::warn!(
            "[s9vm] guest image entry {:#x} is outside every loadable segment",
            image.entry()
        );
    }

    // Map and populate under one exclusive memory transaction. The rollback
    // list contains only ranges created by this call, never pre-existing RAM.
    let loaded = with_world_memory(world_id, caps, |memory| {
        let mut mapped: Vec<(u64, u64)> = Vec::new();
        for segment in image.segments() {
            let gpa = match image.segment_gpa(load_base_gpa, segment) {
                Some(gpa) => gpa,
                None => {
                    rollback_load_mappings(memory, &mapped);
                    return Err(VmError::Map(MapError::InvalidRange));
                }
            };
            if let Err(error) = memory.map(caps, gpa, segment.page_len(), segment.perms_bits(), 0) {
                rollback_load_mappings(memory, &mapped);
                return Err(error);
            }
            mapped.push((gpa, segment.page_len()));
        }
        for segment in image.segments() {
            if let Err(error) = copy_segment(memory, &image, segment, load_base_gpa) {
                rollback_load_mappings(memory, &mapped);
                return Err(error);
            }
        }
        Ok(LoadedImage {
            entry,
            image_base: load_base_gpa,
            span_min,
            span_max,
        })
    })?;

    log::info!(
        "[s9vm] image loaded at {:#x}: {} segment(s), {} page(s), entry {:#x}",
        load_base_gpa,
        image.segment_count(),
        image.total_pages(),
        entry
    );
    Ok(loaded)
}

/// Loads a Linux `bzImage` (64-bit boot protocol) into a world.
///
/// Parses and plans the image, maps the low boot objects, the `init_size`
/// kernel window and the optional initrd, copies the protected-mode kernel
/// and the boot objects, builds the `boot_params` zero page and the guest
/// identity page tables. The whole operation runs under one exclusive memory
/// transaction: any failure unmaps the ranges installed by this call and
/// leaves the world intact.
pub fn load_linux_boot(
    world_id: u64,
    caps: &HwCaps,
    image_bytes: &[u8],
    cmdline: &[u8],
    initrd: Option<&[u8]>,
) -> Result<crate::s9vm::linuxload::LinuxLoadInfo, VmError> {
    let rsdp = {
        let worlds = WORLDS.lock();
        worlds
            .get(&world_id)
            .map(|world| world.acpi_base)
            .unwrap_or(0)
    };
    let info = with_world_memory(world_id, caps, |memory| {
        crate::s9vm::linuxload::load_linux_into_world(
            memory,
            caps,
            image_bytes,
            cmdline,
            initrd,
            rsdp,
        )
    })?;
    log::info!(
        "[s9vm] linux loaded: entry={:#x} base={:#x} end={:#x} boot_params={:#x} \
         gdt={:#x} stack={:#x} cr3={:#x} initrd={:#x} span={:#x}..{:#x}",
        info.entry,
        info.kernel_base,
        info.kernel_end,
        info.boot_params_gpa,
        info.gdt_gpa,
        info.stack_top,
        info.cr3,
        info.initrd_gpa,
        info.span_min,
        info.span_max
    );
    Ok(info)
}

fn rollback_load_mappings(memory: &mut WorldMemory, mapped: &[(u64, u64)]) {
    for &(gpa, _) in mapped.iter().rev() {
        if !memory.unmap_mapping(gpa) {
            // The reservation stays counted against the world quota: do not
            // pretend the rollback succeeded.
            log::warn!("[s9vm] load rollback: mapping at {:#x} not removed", gpa);
        }
    }
}

/// Loads a guest module/initrd blob into a world's guest memory.
///
/// This is the initrd/module companion of [`load_image`]: the bytes are not
/// parsed, they are mapped read/write at `gpa` and copied verbatim. `gpa` must
/// be 4 KiB aligned, the blob must be non-empty and at most
/// [`MAX_MODULE_BYTES`], and at most [`MAX_MODULES_PER_WORLD`] ranges can be
/// recorded per world. The range is recorded for [`write_boot_params`].
///
/// Loading is transactional: a full module table, failed mapping or failed
/// copy removes the range installed by this call.
pub fn load_module(world_id: u64, caps: &HwCaps, gpa: u64, bytes: &[u8]) -> Result<(), VmError> {
    if gpa % PAGE_SIZE != 0 || bytes.is_empty() || bytes.len() > MAX_MODULE_BYTES {
        return Err(VmError::Map(MapError::InvalidRange));
    }
    let len = bytes.len() as u64;
    if gpa.checked_add(len).is_none_or(|end| end > MAX_GPA) {
        return Err(VmError::Map(MapError::InvalidRange));
    }
    let existing = {
        let mut worlds = WORLDS.lock();
        let world = worlds.get_mut(&world_id).ok_or(VmError::Unknown)?;
        if world.closing || world.modules.len() >= MAX_MODULES_PER_WORLD {
            return Err(VmError::Map(MapError::InvalidRange));
        }
        ensure_mutable(world)?;
        world.memory_busy = true;
        world.memory.take()
    };
    let mut memory = match existing {
        Some(memory) => memory,
        None => match WorldMemory::new(DEFAULT_QUOTA_PAGES) {
            Ok(memory) => memory,
            Err(error) => {
                clear_memory_busy(world_id);
                return Err(error);
            }
        },
    };
    let page_len = len.div_ceil(PAGE_SIZE) * PAGE_SIZE;
    if let Err(error) = memory.map(caps, gpa, page_len, 0b011, 0) {
        let mut worlds = WORLDS.lock();
        if let Some(world) = worlds.get_mut(&world_id) {
            world.memory_busy = false;
            let wakes = vcpu_run_waiters(world);
            if !world.closing {
                world.memory = Some(memory);
                drop(worlds);
                wake_waiters(wakes);
            } else {
                drop(worlds);
                wake_waiters(wakes);
                memory.destroy();
                return Err(VmError::Unknown);
            }
        } else {
            drop(worlds);
            memory.destroy();
        }
        return Err(error);
    }
    if let Err(error) = copy_module_bytes(&memory, gpa, bytes) {
        let _ = memory.unmap_mapping(gpa);
        let mut worlds = WORLDS.lock();
        if let Some(world) = worlds.get_mut(&world_id) {
            world.memory_busy = false;
            let wakes = vcpu_run_waiters(world);
            if !world.closing {
                world.memory = Some(memory);
                drop(worlds);
                wake_waiters(wakes);
            } else {
                drop(worlds);
                wake_waiters(wakes);
                memory.destroy();
                return Err(VmError::Unknown);
            }
        } else {
            drop(worlds);
            memory.destroy();
        }
        return Err(error);
    }

    let pages = memory.pages();
    let mut worlds = WORLDS.lock();
    let Some(world) = worlds.get_mut(&world_id) else {
        drop(worlds);
        memory.destroy();
        return Err(VmError::Unknown);
    };
    world.memory_busy = false;
    let wakes = vcpu_run_waiters(world);
    if world.closing {
        drop(worlds);
        wake_waiters(wakes);
        memory.destroy();
        return Err(VmError::Unknown);
    }
    if world.modules.len() >= MAX_MODULES_PER_WORLD {
        let _ = memory.unmap_mapping(gpa);
        let pages = memory.pages();
        world.memory = Some(memory);
        world.record.mapped_pages = pages;
        drop(worlds);
        wake_waiters(wakes);
        return Err(VmError::Map(MapError::InvalidRange));
    }
    world.memory = Some(memory);
    world.record.mapped_pages = pages;
    world.memory_generation = world.memory_generation.saturating_add(1);
    // The mappings of the world changed: every vCPU that already has a
    // hardware context must drop its cached translations before its next
    // entry.
    for slot in world.vcpus.iter_mut() {
        if let Some(hardware) = slot.hardware.as_mut() {
            hardware.flush_second_level();
        }
    }
    world.modules.push(GuestModule { base: gpa, len });
    let module_count = world.modules.len();
    drop(worlds);
    wake_waiters(wakes);
    if caps.invept && crate::s9vm::active_cpu_count() > 0 {
        unsafe {
            crate::s9vm::control::invalidate_second_level_all();
        }
    }
    log::info!(
        "[s9vm] module loaded at {:#x}: {} byte(s), {}/{} module(s)",
        gpa,
        len,
        module_count,
        MAX_MODULES_PER_WORLD
    );
    Ok(())
}

fn copy_module_bytes(memory: &WorldMemory, gpa: u64, bytes: &[u8]) -> Result<(), VmError> {
    let mut offset = 0usize;
    while offset < bytes.len() {
        let page_offset = (offset as u64) & (PAGE_SIZE - 1);
        let chunk = core::cmp::min(bytes.len() - offset, (PAGE_SIZE - page_offset) as usize);
        let hpa = memory
            .translate(gpa + offset as u64)
            .ok_or(VmError::Map(MapError::NotMapped))?;
        // SAFETY: `hpa` belongs to a frame reserved for this world and is
        // mapped through the HHDM; `chunk` stays inside one page.
        unsafe {
            core::ptr::copy_nonoverlapping(
                bytes[offset..].as_ptr(),
                crate::memory::phys_to_virt(hpa) as *mut u8,
                chunk,
            );
        }
        offset += chunk;
    }
    Ok(())
}

/// Stores the guest kernel command line for a world.
///
/// At most [`CMDLINE_MAX`] bytes are accepted. The buffer is NUL-padded and
/// **not** NUL-terminated: its stored length is authoritative and is returned.
pub fn set_cmdline(world_id: u64, bytes: &[u8]) -> Result<usize, VmError> {
    if bytes.len() > CMDLINE_MAX {
        return Err(VmError::Map(MapError::InvalidRange));
    }
    let mut worlds = WORLDS.lock();
    let world = worlds.get_mut(&world_id).ok_or(VmError::Unknown)?;
    if world.closing {
        return Err(VmError::Unknown);
    }
    if migration_blocks_mutations(world) || world.memory_busy || world.active_runs != 0 {
        return Err(VmError::Busy);
    }
    world.cmdline = [0u8; CMDLINE_MAX];
    world.cmdline[..bytes.len()].copy_from_slice(bytes);
    world.cmdline_len = bytes.len();
    log::info!("[s9vm] command line stored: {} byte(s)", bytes.len());
    Ok(bytes.len())
}

/// Modules recorded for a world, in insertion order.
pub fn modules(world_id: u64) -> Option<Vec<GuestModule>> {
    WORLDS
        .lock()
        .get(&world_id)
        .map(|world| world.modules.clone())
}

/// Command line recorded for a world, with its authoritative length.
pub fn cmdline(world_id: u64) -> Option<Vec<u8>> {
    WORLDS
        .lock()
        .get(&world_id)
        .map(|world| world.cmdline[..world.cmdline_len].to_vec())
}

/// Copies the file-backed bytes of one segment and zeroes its BSS.
fn copy_segment(
    memory: &WorldMemory,
    image: &Image<'_>,
    segment: &Segment,
    load_base_gpa: u64,
) -> Result<(), VmError> {
    let file_bytes = image
        .bytes_for_segment(segment)
        .ok_or(VmError::Map(MapError::NotMapped))?;
    let page_gpa = image
        .segment_gpa(load_base_gpa, segment)
        .ok_or(VmError::Map(MapError::InvalidRange))?;
    let page_start = segment.page_start();
    let file_end_vaddr = segment.vaddr + segment.filesz;
    let end_vaddr = segment.end_vaddr();
    for index in 0..segment.page_count() {
        let page_vaddr = page_start + index * PAGE_SIZE;
        let page_end_vaddr = page_vaddr + PAGE_SIZE;
        let hpa = memory
            .translate(page_gpa + index * PAGE_SIZE)
            .ok_or(VmError::Map(MapError::NotMapped))?;
        let page_virt = crate::memory::phys_to_virt(hpa) as *mut u8;
        // File-backed bytes of this page.
        let copy_start = core::cmp::max(page_vaddr, segment.vaddr);
        let copy_end = core::cmp::min(page_end_vaddr, file_end_vaddr);
        if copy_start < copy_end {
            let length = (copy_end - copy_start) as usize;
            let source_offset = (copy_start - segment.vaddr) as usize;
            let destination_offset = (copy_start - page_vaddr) as usize;
            // SAFETY: the page is owned by this world and mapped by the HHDM;
            // `length` bytes stay inside one page, and `source_offset` stays
            // inside the file-backed slice of the segment.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    file_bytes.as_ptr().add(source_offset),
                    page_virt.add(destination_offset),
                    length,
                );
            }
        }
        // Zero-filled tail (BSS) of this page.
        let zero_start = core::cmp::max(page_vaddr, file_end_vaddr);
        let zero_end = core::cmp::min(page_end_vaddr, end_vaddr);
        if zero_start < zero_end {
            let length = (zero_end - zero_start) as usize;
            let destination_offset = (zero_start - page_vaddr) as usize;
            // SAFETY: same page as above; the zeroed range stays inside it.
            unsafe {
                core::ptr::write_bytes(page_virt.add(destination_offset), 0, length);
            }
        }
    }
    Ok(())
}

/// vCPU layer errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VcpuRegistryError {
    /// Unknown world.
    WorldUnknown,
    /// Unknown vCPU.
    Unknown,
    /// vCPU limit reached for this world.
    Limit,
    /// APIC identifier does not fit the architectural 8-bit field.
    InvalidApicId,
    /// APIC identifier is already registered in this world.
    DuplicateApicId,
    /// Incompatible ABI version.
    BadAbiVersion,
    /// Task creation, publication or bounded teardown is still in progress.
    Thread,
    /// A migration session owns the world.
    Busy,
}

/// vCPU execution errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunError {
    /// Unknown vCPU.
    UnknownVcpu,
    /// The world has no mapped guest memory.
    NoMemory,
    /// The supplied guest state is invalid (see `guest::GuestError`).
    InvalidGuestState,
    /// Hardware is not activated on this CPU.
    HardwareNotReady,
    /// Hardware error during execution.
    Hardware(VcpuError),
    /// The limit of consecutive summarized exits is reached (pathological
    /// loop).
    ExitStorm,
    /// A `RUN` is already in flight for this vCPU.
    Busy,
    /// The world is paused.
    Paused,
    /// The operation did not complete within the caller's budget.
    Timeout,
}

impl From<VcpuError> for RunError {
    fn from(value: VcpuError) -> Self {
        Self::Hardware(value)
    }
}

/// Number of exits resumed or replayed by the kernel in one time slice. A
/// spent slice is not an error: the vCPU task yields with interrupts enabled
/// and re-enters the guest.
const RUN_SLICE_EXITS: u32 = 64;

/// Consecutive replays that leave both RIP and RCX unchanged before the guest
/// is declared stuck. Below [`RUN_SLICE_EXITS`] so one slice can detect it.
const MAX_STALLED_REPLAYS: u32 = 32;

/// True if an exit can be resumed immediately by the kernel.
const fn is_resumable(class: ExitClass) -> bool {
    matches!(
        class,
        ExitClass::ExternalInterrupt
            | ExitClass::InterruptWindow
            | ExitClass::Apic
            | ExitClass::PreemptionTimer
    )
}

fn load_guest_pdptes(memory: &WorldMemory, cr3: u64) -> [u64; 4] {
    let base = cr3 & !0x1F;
    let mut bytes = [0u8; 32];
    for (offset, byte) in bytes.iter_mut().enumerate() {
        let Some(hpa) = memory.translate(base + offset as u64) else {
            return [0; 4];
        };
        // SAFETY: HHDM maps the translated guest frame.
        *byte = unsafe { *(crate::memory::phys_to_virt(hpa) as *const u8) };
    }
    crate::s9vm::guest::pdptes_from_bytes(&bytes)
}

fn regs_from_guest(guest: &GuestState, base: &VmmRegs) -> VmmRegs {
    VmmRegs {
        abi_version: strat9_abi::vmm::VMM_ABI_VERSION,
        flags: base.flags,
        rax: guest.rax,
        rbx: guest.rbx,
        rcx: guest.rcx,
        rdx: guest.rdx,
        rsi: guest.rsi,
        rdi: guest.rdi,
        rbp: guest.rbp,
        rsp: guest.rsp,
        r8: guest.r8,
        r9: guest.r9,
        r10: guest.r10,
        r11: guest.r11,
        r12: guest.r12,
        r13: guest.r13,
        r14: guest.r14,
        r15: guest.r15,
        rip: guest.rip,
        rflags: guest.rflags,
        cr0: guest.cr0,
        cr3: guest.cr3,
        cr4: guest.cr4,
        efer: guest.efer,
    }
}

/// Names the access type encoded in an EPT-violation qualification.
///
/// Bits 2:0 are read/write/execute; bit 8 SET means the final translation of
/// the guest linear address (the GPA is the faulting address), CLEAR means a
/// guest-page-table walk (the GPA is a paging-structure address).
pub(crate) fn ept_access_name(qualification: u64) -> &'static str {
    let access = match qualification & 0x7 {
        0b001 => "read",
        0b010 => "write",
        0b100 => "execute",
        _ => "read/write",
    };
    if qualification & (1 << 8) != 0 {
        access
    } else {
        "page-table walk"
    }
}

fn event_from_exit(exit: &ExitInfo, vcpu_id: u64, guest_rax: u64) -> VmmExitEvent {
    let class = exit.class();
    let mut event = VmmExitEvent {
        abi_version: strat9_abi::vmm::VMM_ABI_VERSION,
        vcpu_id,
        gpa: exit.guest_physical_address,
        flags: 0,
        ..VmmExitEvent::default()
    };
    match class {
        ExitClass::IoPort => {
            let qualification = exit.qualification;
            event.kind = exit_kind::IO_PORT;
            event.port = ((qualification >> 16) & 0xFFFF) as u32;
            event.size = ((qualification & 0x7) + 1) as u32;
            // Bit 3: 0 = OUT, 1 = IN. For an OUT the policy needs the data the
            // guest wrote, otherwise every debug-port byte reads as zero.
            let direction_in = (qualification >> 3) & 1 != 0;
            event.flags = u32::from(direction_in);
            if !direction_in {
                let width = u64::from(event.size.min(8));
                let mask = if width >= 8 {
                    u64::MAX
                } else {
                    (1u64 << (width * 8)) - 1
                };
                event.value = guest_rax & mask;
            }
        }
        ExitClass::Halt => {
            event.kind = exit_kind::HALT;
        }
        ExitClass::EptViolation => {
            event.kind = exit_kind::TRANSLATION;
            // Bits 2:0 of the EPT qualification: read/write/execute.
            event.flags = (exit.qualification & 0x7) as u32;
        }
        ExitClass::ExceptionOrNmi => {
            event.kind = exit_kind::EXCEPTION;
            event.flags = exit.interrupt_info;
        }
        ExitClass::PreemptionTimer => {
            event.kind = exit_kind::PREEMPTION_TIMER;
        }
        _ => {
            event.kind = exit_kind::OTHER;
            event.flags = exit.raw_reason;
        }
    }
    // A policy-driven I/O replay must advance the guest RIP itself: the
    // hardware leaves GUEST_RIP at the faulting instruction for port exits.
    event.instruction_length = exit.instruction_length;
    event
}

/// Runs a vCPU until the next "policy" exit and queues the corresponding event
/// in the world's queue.
///
/// Exits that are purely hostile to throughput (external interrupt, interrupt
/// window, APIC, preemption timer) are resumed immediately by the kernel; all
/// the others are reported back to policy.
///
/// # Timing
///
/// Every guest entry is bracketed by two time-stamp counter reads. The delta is
/// recorded in the world's cumulative timing aggregates, per exit class: the
/// decoded reason for exits that reach policy, the functional class for exits
/// replayed by the kernel. Because the pair spans the guest entry and the exit
/// delivery, the delta measures the entry/exit cost **on the CPU that runs the
/// vCPU** only for single-instruction exits (I/O port, MSR access, second-level
/// violation), where the guest time is negligible; for asynchronous exits
/// (external interrupt, preemption timer, halt) it also contains the guest time
/// slice that preceded the exit, and must not be read as the exit latency.
/// Device-model replay latency is measured separately around the replay.
///
/// The sliding window of the rate meters is advanced once per call: one call is
/// one time slice.
///
/// Returns `Ok(true)` when the slice was spent without a policy exit: the caller
/// calls again with `resume` set, so a busy world is waited out, not reported.
pub fn run_vcpu(vcpu_id: u64, caps: &HwCaps, resume: bool) -> Result<bool, RunError> {
    if crate::s9vm::active_cpu_count() == 0 {
        return Err(RunError::HardwareNotReady);
    }
    let (
        world_id,
        pointer,
        hardware,
        pending_cpu,
        regs,
        guest,
        pending_nmi,
        runtime,
        apics,
        current_apic,
        control,
        stop,
        auto_engine,
        apicv_hw,
        guest_apic_id,
        tsc_offset,
        memory_generation,
    ) = {
        let mut worlds = WORLDS.lock();
        let world = vcpu_world_mut(&mut worlds, vcpu_id).ok_or(RunError::UnknownVcpu)?;
        let machine_busy = world.runtime.lock().machine_checked_out;
        if world.memory_busy || world.iommu_busy || machine_busy || world.migration.blocks_run() {
            return if resume { Ok(true) } else { Err(RunError::Busy) };
        }
        let memory = world.memory.as_ref().ok_or(RunError::NoMemory)?;
        let pointer = memory.second_level_pointer(caps);
        let memory_generation = world.memory_generation;
        let current_apic = world
            .vcpus
            .iter()
            .position(|slot| slot.id == vcpu_id)
            .ok_or(RunError::UnknownVcpu)?;
        let apics = Arc::clone(&world.apics);
        if current_apic >= apics.len() {
            return Err(RunError::UnknownVcpu);
        }
        let slot = &mut world.vcpus[current_apic];
        if let Some(hw) = slot.hardware.as_mut() {
            if hw.pdpte_reload_pending() {
                let cr3 = hw.guest().cr3;
                let pdptes = match world.memory.as_ref() {
                    Some(memory) => load_guest_pdptes(memory, cr3),
                    None => [0; 4],
                };
                hw.set_pdptes(pdptes);
            }
        }
        apply_pending_smp(slot);
        world.active_runs = world.active_runs.saturating_add(1);
        slot.in_guest = true;
        (
            world.record.id,
            pointer,
            slot.hardware.take(),
            slot.pending_cpu.take(),
            slot.regs,
            slot.guest.take(),
            core::mem::replace(&mut slot.pending_nmi, false),
            Arc::clone(&world.runtime),
            Arc::clone(&world.apics),
            current_apic,
            Arc::clone(&world.control),
            Arc::clone(&slot.stop),
            slot.auto_sched.is_autonomous(),
            slot.apicv_hw,
            slot.apic_id as u8,
            slot.tsc_offset,
            memory_generation,
        )
    };
    let mut registry = RunRegistryGuard {
        world_id,
        vcpu_id,
        hardware,
        pending_cpu,
        regs,
        guest,
        pending_nmi,
    };

    let timing_on = timing_enabled();
    let mut timing = WorldTiming::default();
    let mut stats = WorldStats::default();
    let mut handler_timing = ExitLatencyHistogram::default();
    let mut resumed = false;
    let mut suppress_halt = false;
    let mut slice_expired = false;
    let mut hardware = match registry.hardware.take() {
        Some(existing) => {
            resumed = existing.entered();
            existing
        }
        None => match HwVcpu::new(caps, pointer) {
            Ok(hardware) => hardware,
            Err(error) => return Err(RunError::Hardware(error)),
        },
    };

    let mut guest = guest.unwrap_or_else(|| GuestState::from_abi_regs(&regs));
    let fixed = FixedBits::new(
        caps.cr0_fixed0,
        caps.cr0_fixed1,
        caps.cr4_fixed0,
        caps.cr4_fixed1,
    );
    let mut result = Ok(());
    let mut guest_loaded = false;
    let validation = if resumed {
        guest.validate_fixed_cr(&fixed, caps.unrestricted_guest)
    } else {
        guest.validate(&fixed, caps.unrestricted_guest)
    };
    if let Err(error) = validation {
        log::warn!(
            "[s9vm] vcpu {}: invalid guest state ({:?}): cr0={:#x} cr3={:#x} cr4={:#x} \
             efer={:#x} rip={:#x} rsp={:#x} rflags={:#x}",
            vcpu_id,
            error,
            regs.cr0,
            regs.cr3,
            regs.cr4,
            regs.efer,
            regs.rip,
            regs.rsp,
            regs.rflags
        );
        result = Err(RunError::InvalidGuestState);
    }

    if result.is_ok() {
        stats.runs += 1;
        // SAFETY: VT-x is active on this CPU; the context belongs to this vCPU
        // and no other task can enter it while `run_in_flight` is set.
        unsafe {
            if caps.invept {
                let cpu = crate::arch::x86_64::percpu::current_cpu_index();
                let epoch_flush =
                    hardware.needs_second_level_flush(cpu, memory_generation);
                if !hardware.tags_translations() || epoch_flush {
                    crate::s9vm::control::invalidate_second_level(
                        hardware.second_level_pointer(),
                    );
                }
            }
            if let Err(error) = hardware.clear() {
                result = Err(RunError::Hardware(error));
            } else {
                if let Err(error) = hardware.load() {
                    result = Err(RunError::Hardware(error));
                }
                if result.is_ok() {
                    if let Err(error) = hardware.configure_host() {
                        result = Err(RunError::Hardware(error));
                    } else if resumed {
                        match hardware.refresh_system_state() {
                            Ok(()) => guest.import_system_state(hardware.guest()),
                            Err(error) => result = Err(RunError::Hardware(error)),
                        }
                    }
                }
                if result.is_ok() {
                    hardware.set_apicv_hw(apicv_hw, guest_apic_id);
                    hardware.set_tsc_offset(tsc_offset);
                    if let Err(error) = hardware.configure(caps, &guest) {
                        result = Err(RunError::Hardware(error));
                    } else {
                        guest_loaded = true;
                        if let Some((msr, fpu)) = registry.pending_cpu.take() {
                            match hardware.restore_cpu_state(&msr, &fpu) {
                                Ok(()) => {}
                                Err(error) => {
                                    registry.pending_cpu = Some((msr, fpu));
                                    result = Err(RunError::Hardware(error));
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // Event handed to policy once the vCPU registry state is committed (see
    // the end of this function): publishing it before the commit would let a
    // policy thread act on registers the run is about to overwrite.
    let mut policy_event: Option<VmmExitEvent> = None;
    let mut pending_io: Option<(bool, u8)> = None;
    if result.is_ok() {
        prepare_run_devices(&runtime, &apics, current_apic, &mut hardware);
        // SAFETY: the control block is loaded and the guest is inactive.
        unsafe {
            if let Err(error) = hardware.set_interrupt_window_exiting(caps, false) {
                result = Err(RunError::Hardware(error));
            } else if let Err(error) = hardware.set_external_interrupt_exiting(caps, true) {
                result = Err(RunError::Hardware(error));
            }
        }

        let mut resumed_exits = 0u32;
        let mut stalled_replays = 0u32;
        let mut window_armed = false;
        while result.is_ok() {
            let world_control = control.load(Ordering::Acquire);
            if world_control & WORLD_CLOSING != 0 || stop.load(Ordering::Acquire) {
                result = Err(RunError::UnknownVcpu);
                break;
            }
            if world_control & WORLD_PAUSED != 0 {
                runtime.lock().machine.reset_wall_clock();
                result = Err(RunError::Paused);
                break;
            }
            if hardware.pdpte_reload_pending() {
                let cr3 = hardware.guest().cr3;
                let pdptes = {
                    let worlds = WORLDS.lock();
                    worlds
                        .get(&world_id)
                        .and_then(|world| world.memory.as_ref())
                        .map(|memory| load_guest_pdptes(memory, cr3))
                        .unwrap_or([0; 4])
                };
                hardware.set_pdptes(pdptes);
                // SAFETY: the control block is loaded and the guest inactive.
                if let Err(error) = unsafe { hardware.write_pdptes() } {
                    result = Err(RunError::Hardware(error));
                    break;
                }
            }
            // An event still waiting for injection would be lost by the next
            // `configure`, so the slice only ends once it has been delivered.
            if resumed_exits >= RUN_SLICE_EXITS && !hardware.event_pending() {
                slice_expired = true;
                break;
            }

            // The APIC lock is held only while preparing/observing an entry or
            // processing an exit, never while the guest executes. External
            // injections therefore cannot be overwritten by a stale copy.
            let mut apic = apics[current_apic].lock();
            if let Err(error) = hardware.set_virtual_cr8(tpr_to_cr8(apic.tpr())) {
                result = Err(RunError::Hardware(error));
                break;
            }
            let pending = apic.pending_vector();
            let selected = exit::select_injection(
                registry.pending_nmi && !hardware.event_pending(),
                false,
                pending.is_some(),
            );
            if selected == Some(exit::InjectionClass::Nmi) {
                // SAFETY: the control block is loaded and the guest inactive.
                if let Err(error) = unsafe { hardware.inject_nmi() } {
                    result = Err(RunError::Hardware(error));
                    break;
                }
                registry.pending_nmi = false;
            }
            let mut interruptible = hardware.guest().rflags & RFLAGS_IF != 0;
            let event_pending = hardware.event_pending();
            if interruptible && pending.is_some() && !event_pending {
                // SAFETY: the control block is loaded.
                match unsafe { hardware.interruptibility() } {
                    Ok(state) => interruptible = interrupt_deliverable(true, state),
                    Err(error) => {
                        result = Err(RunError::Hardware(error));
                        break;
                    }
                }
            }
            match interrupt_action(
                pending.is_some() && !event_pending,
                interruptible,
                window_armed,
            ) {
                InterruptAction::Inject => {
                    if let Some(vector) = pending {
                        // SAFETY: control block loaded, guest inactive.
                        if let Err(error) = unsafe { hardware.inject_interrupt(vector) } {
                            result = Err(RunError::Hardware(error));
                            break;
                        }
                        let _ = apic.service();
                        stats.injected_interrupts += 1;
                    }
                    if window_armed {
                        // SAFETY: control block loaded, guest inactive.
                        match unsafe { hardware.set_interrupt_window_exiting(caps, false) } {
                            Ok(_) => window_armed = false,
                            Err(error) => {
                                result = Err(RunError::Hardware(error));
                                break;
                            }
                        }
                    }
                }
                InterruptAction::ArmWindow => {
                    // SAFETY: control block loaded, guest inactive.
                    match unsafe { hardware.set_interrupt_window_exiting(caps, true) } {
                        Ok(armed) => {
                            if armed {
                                stats.windows_armed += 1;
                            }
                            window_armed = armed;
                        }
                        Err(error) => {
                            result = Err(RunError::Hardware(error));
                            break;
                        }
                    }
                }
                InterruptAction::DisarmWindow => {
                    // SAFETY: control block loaded, guest inactive.
                    match unsafe { hardware.set_interrupt_window_exiting(caps, false) } {
                        Ok(_) => window_armed = false,
                        Err(error) => {
                            result = Err(RunError::Hardware(error));
                            break;
                        }
                    }
                }
                InterruptAction::None => {}
            }
            drop(apic);

            let entry_tsc = crate::arch::x86_64::rdtsc();
            // SAFETY: control block loaded, host interrupts disabled by caller.
            let run_result = unsafe { hardware.run() };
            let exit_tsc = crate::arch::x86_64::rdtsc();
            let exit_cycles = exit_tsc.saturating_sub(entry_tsc);

            // Only exit replication is serialized. The guest ran without any
            // world/registry/APIC lock held.
            let mut runtime_guard = runtime.lock();
            let mut apic = apics[current_apic].lock();
            let tsc_hz = crate::s9vm::tsc::get()
                .map(|frequency| frequency.hz())
                .unwrap_or(0);
            apic.advance_wall(exit_tsc.wrapping_add(tsc_offset), tsc_hz);
            let _ = runtime_guard
                .machine
                .advance_wall(exit_tsc, &mut apic, tsc_hz);

            match run_result {
                Ok(exit) => {
                    let class = exit.class();
                    if matches!(class, ExitClass::TripleFault | ExitClass::EntryFailure) {
                        let guest = hardware.guest();
                        log::error!(
                            "[s9vm] vcpu {}: guest {} rip={:#x} rsp={:#x} rflags={:#x} \
                             cr0={:#x} cr3={:#x} cr4={:#x} efer={:#x} info={:#x}",
                            vcpu_id,
                            if class == ExitClass::TripleFault {
                                "triple fault"
                            } else {
                                "entry failure"
                            },
                            guest.rip,
                            guest.rsp,
                            guest.rflags,
                            guest.cr0,
                            guest.cr3,
                            guest.cr4,
                            guest.efer,
                            exit.interrupt_info
                        );
                    }
                    if matches!(
                        class,
                        ExitClass::IoPort
                            | ExitClass::Msr
                            | ExitClass::EptViolation
                            | ExitClass::Cpuid
                            | ExitClass::ExtendedState
                            | ExitClass::ControlRegister
                    ) {
                        let before = (hardware.guest().rip, hardware.guest().rcx);
                        let handler_tsc =
                            timing_on.then(|| crate::arch::x86_64::rdtsc());
                        let handled = if class == ExitClass::ControlRegister {
                            match unsafe {
                                hardware.handle_cr_exit(
                                    exit.qualification,
                                    exit.instruction_length,
                                )
                            } {
                                Ok(true) => Ok(true),
                                Err(error) => {
                                    result = Err(RunError::Hardware(error));
                                    break;
                                }
                                Ok(false) => match decode_cr8_access(exit.qualification) {
                                Some(Cr8Access::Write { register }) => {
                                    let value = hardware.guest_gpr(register) & 0xF;
                                    if let Err(error) = hardware.set_virtual_cr8(value) {
                                        result = Err(RunError::Hardware(error));
                                        break;
                                    }
                                    // LocalApic has no dedicated set_tpr API in
                                    // this tree; its MMIO TPR write is equivalent.
                                    apic.mmio_write(
                                        crate::s9vm::apic::reg::TPR,
                                        u32::from(cr8_to_tpr(value)),
                                    );
                                    let next_rip = hardware
                                        .guest()
                                        .rip
                                        .wrapping_add(u64::from(exit.instruction_length));
                                    // SAFETY: hardware current, guest inactive.
                                    unsafe { hardware.set_guest_rip(next_rip) };
                                    Ok(true)
                                }
                                Some(Cr8Access::Read { register }) => {
                                    let value = u64::from(hardware.virtual_cr8() & 0xF);
                                    // SAFETY: hardware current, guest inactive.
                                    unsafe { hardware.set_guest_gpr(register, value) };
                                    let next_rip = hardware
                                        .guest()
                                        .rip
                                        .wrapping_add(u64::from(exit.instruction_length));
                                    // SAFETY: hardware current, guest inactive.
                                    unsafe { hardware.set_guest_rip(next_rip) };
                                    Ok(true)
                                }
                                None => {
                                    // AMD-V CR exits do not carry the VT-x
                                    // qualification; replay CR8 from the
                                    // instruction bytes through the normal
                                    // exit handler.
                                    // SAFETY: hardware current, guest inactive.
                                    unsafe {
                                        runtime_guard.machine.handle(
                                            &mut hardware,
                                            &mut apic,
                                            &exit,
                                        )
                                    }
                                }
                                }
                            }
                        } else if class == ExitClass::ExtendedState
                            && exit.reason.reason == exit::XSETBV
                        {
                            // SAFETY: hardware current, guest inactive.
                            match unsafe { hardware.emulate_xsetbv() } {
                                Ok(()) => Ok(true),
                                Err(VcpuError::InvalidXcr0) => {
                                    // SAFETY: hardware current, guest inactive.
                                    if let Err(error) =
                                        unsafe { hardware.inject_general_protection() }
                                    {
                                        result = Err(RunError::Hardware(error));
                                        break;
                                    }
                                    Ok(true)
                                }
                                Err(error) => {
                                    result = Err(RunError::Hardware(error));
                                    break;
                                }
                            }
                        } else {
                            // SAFETY: hardware current, guest inactive.
                            unsafe {
                                runtime_guard
                                    .machine
                                    .handle(&mut hardware, &mut apic, &exit)
                            }
                        };
                        let handler_cycles = handler_tsc
                            .map(|start| crate::arch::x86_64::rdtsc().saturating_sub(start))
                            .unwrap_or(0);
                        match handled {
                            Ok(true) => {
                                if timing_on {
                                    timing.record(class, exit_cycles);
                                    handler_timing.record(handler_cycles);
                                }
                                if class == ExitClass::Msr {
                                    // SAFETY: hardware current, guest inactive.
                                    if let Err(error) = unsafe { hardware.sync_msr_state() } {
                                        result = Err(RunError::Hardware(error));
                                        break;
                                    }
                                }
                                // REP string I/O keeps RIP but moves RCX.
                                if before == (hardware.guest().rip, hardware.guest().rcx) {
                                    stalled_replays += 1;
                                } else {
                                    stalled_replays = 0;
                                }
                                if stalled_replays >= MAX_STALLED_REPLAYS {
                                    log::warn!(
                                        "[s9vm] vcpu {}: exit storm, no progress \
                                         (class {:?}, rip {:#x})",
                                        vcpu_id,
                                        class,
                                        before.0
                                    );
                                    result = Err(RunError::ExitStorm);
                                    break;
                                }
                                resumed_exits = resumed_exits.saturating_add(1);
                                stats.emulated_exits += 1;
                                match class {
                                    ExitClass::IoPort => stats.emulated_io += 1,
                                    ExitClass::EptViolation => stats.emulated_mmio += 1,
                                    ExitClass::Msr => stats.emulated_msr += 1,
                                    _ => {}
                                }
                                let frames = runtime_guard.machine.drain_network_frames();
                                for frame in frames {
                                    if frame.len() > MAX_FRAME_SIZE
                                        || frame.len() > MAX_NETWORK_OUTPUT_BYTES
                                    {
                                        continue;
                                    }
                                    // Keep both the frame count and the byte
                                    // total within their bounds: evict oldest
                                    // frames until the new frame fits.
                                    while !runtime_guard.network_output.is_empty()
                                        && (runtime_guard.network_output.len()
                                            >= MAX_NETWORK_OUTPUT_FRAMES
                                            || runtime_guard
                                                .network_output_bytes
                                                .saturating_add(frame.len())
                                                > MAX_NETWORK_OUTPUT_BYTES)
                                    {
                                        let dropped = runtime_guard.network_output.remove(0);
                                        runtime_guard.network_output_bytes = runtime_guard
                                            .network_output_bytes
                                            .saturating_sub(dropped.len());
                                    }
                                    runtime_guard.network_output_bytes = runtime_guard
                                        .network_output_bytes
                                        .saturating_add(frame.len());
                                    runtime_guard.network_output.push(frame);
                                }
                                let output = runtime_guard.machine.drain_console();
                                if !output.is_empty() {
                                    log::info!(
                                        "[s9vm] console: {}",
                                        core::str::from_utf8(&output).unwrap_or("<binary data>")
                                    );
                                    push_console_output(&mut runtime_guard.console_output, &output);
                                }
                                let serial = runtime_guard.machine.drain_serial();
                                if !serial.is_empty() {
                                    log::info!(
                                        "[s9vm] serial: {}",
                                        core::str::from_utf8(&serial).unwrap_or("<binary data>")
                                    );
                                    push_console_output(&mut runtime_guard.console_output, &serial);
                                }
                                // Deliver any ICR write issued by the guest
                                // (MMIO APIC page or x2APIC MSR) across the
                                // world's vCPUs. Drop the current APIC and
                                // runtime locks first: delivery locks other
                                // APICs and the world registry.
                                let pending_ipi = apic.take_pending_ipi();
                                drop(apic);
                                drop(runtime_guard);
                                if let Some((icr_low, icr_high)) = pending_ipi {
                                    deliver_guest_ipi(world_id, vcpu_id, icr_low, icr_high);
                                }
                                continue;
                            }
                            Ok(false) | Err(_) => {}
                        }
                    }

                    if timing_on {
                        timing.record_exit(exit.reason, exit_cycles);
                    }
                    if is_resumable(class) {
                        resumed_exits = resumed_exits.saturating_add(1);
                        if class == ExitClass::PreemptionTimer {
                            stats.timer_exits += 1;
                        }
                        if class == ExitClass::ExternalInterrupt {
                            // Service host IRQs in the short STI window, never
                            // through the guest IDT and never under world locks.
                            drop(apic);
                            drop(runtime_guard);
                            crate::s9vm::vcpu::service_pending_host_interrupts();
                        }
                        continue;
                    }

                    if class == ExitClass::Cache {
                let next_rip = hardware
                    .guest()
                    .rip
                    .wrapping_add(u64::from(exit.instruction_length));
                // SAFETY: hardware current, guest inactive.
                unsafe { hardware.set_guest_rip(next_rip) };
                stats.emulated_exits += 1;
                resumed_exits = resumed_exits.saturating_add(1);
                continue;
            }
            if class == ExitClass::Call || class == ExitClass::MonitorWait {
                if let Err(error) = unsafe { hardware.inject_invalid_opcode() } {
                    result = Err(RunError::Hardware(error));
                    break;
                }
                stats.emulated_exits += 1;
                resumed_exits = resumed_exits.saturating_add(1);
                continue;
            }

            if class == ExitClass::Halt && auto_engine {
                        // Autonomous AP idle: absorb HLT without publishing a
                        // policy exit; the task parks until an interrupt.
                        suppress_halt = true;
                        break;
                    }
                    stats.policy_exits += 1;
                    if class == ExitClass::EptViolation {
                        log::warn!(
                            "[s9vm] vcpu {}: EPT violation gpa={:#x} qual={:#x} \
                             access={} rip={:#x} cr3={:#x} rsp={:#x}",
                            vcpu_id,
                            exit.guest_physical_address,
                            exit.qualification,
                            ept_access_name(exit.qualification),
                            hardware.guest().rip,
                            hardware.guest().cr3,
                            hardware.guest().rsp
                        );
                    }
                    let event = event_from_exit(&exit, vcpu_id, hardware.guest().rax);
                    if class == ExitClass::IoPort {
                        pending_io = Some((event.flags & 1 != 0, event.size as u8));
                    }
                    policy_event = Some(event);
                    break;
                }
                Err(error) => {
                    if let VcpuError::VmFail(code) = error {
                        log::error!(
                            "[s9vm] vcpu {}: VM entry failed (instruction error {:#x}): {}",
                            vcpu_id,
                            code,
                            // SAFETY: the control block is still current.
                            unsafe { hardware.guest_diagnostics() }
                        );
                    }
                    result = Err(RunError::Hardware(error));
                    break;
                }
            }
        }
    }

    if caps.invept && !hardware.tags_translations() {
        unsafe {
            crate::s9vm::control::invalidate_second_level(hardware.second_level_pointer());
        }
    }
    let clear_result = unsafe { hardware.clear() };
    if result.is_ok() {
        if let Err(error) = clear_result {
            result = Err(RunError::Hardware(error));
        }
    }
    if hardware.is_poisoned() {
        result = Err(RunError::Hardware(VcpuError::Control(
            crate::s9vm::control::ControlError::Poisoned,
        )));
    }

    if guest_loaded {
        registry.regs = regs_from_guest(hardware.guest(), &regs);
        registry.guest = Some(*hardware.guest());
    } else {
        registry.guest = Some(guest);
    }
    registry.hardware = Some(hardware);
    {
        let mut runtime_guard = runtime.lock();
        runtime_guard.stats.add(&stats);
        runtime_guard.timing.advance_window();
        runtime_guard.timing.merge_slice(&timing);
        runtime_guard.handler_timing.merge(&handler_timing);
    }
    // Registers and hardware are now back in the registry: the exit event can
    // be published without racing the run's own state commit.
    drop(registry);
    if suppress_halt {
        let mut worlds = WORLDS.lock();
        if let Some((world, index)) = locate_slot(&mut worlds, vcpu_id) {
            let slot = &mut world.vcpus[index];
            slot.auto_sched.on_halt();
        }
        return result.map(|()| false);
    }
    if let Some(event) = policy_event {
        if auto_engine {
            let mut worlds = WORLDS.lock();
            if let Some((world, index)) = locate_slot(&mut worlds, vcpu_id) {
                let slot = &mut world.vcpus[index];
                slot.auto_sched.on_policy_exit();
            }
        }
        {
            let mut worlds = WORLDS.lock();
            if let Some((world, index)) = locate_slot(&mut worlds, vcpu_id) {
                world.vcpus[index].pending_io = pending_io;
            }
        }
        let pushed = {
            let mut runtime_guard = runtime.lock();
            let pushed = runtime_guard.exits.push(event);
            (pushed, Arc::clone(&runtime_guard.exit_wait))
        };
        if let Err(error) = pushed.0 {
            log::warn!(
                "[s9vm] vcpu {}: exit queue full ({:?}); event kind={}",
                vcpu_id,
                error,
                event.kind
            );
            result = Err(RunError::Busy);
        }
        pushed.1.wake_all();
    }
    result.map(|()| slice_expired)
}

/// Puts hardware/register state back and releases RUN admission on every path.
struct RunRegistryGuard {
    world_id: u64,
    vcpu_id: u64,
    hardware: Option<HwVcpu>,
    pending_cpu: Option<(MsrStateSnapshot, FpuStateSnapshot)>,
    regs: VmmRegs,
    guest: Option<GuestState>,
    pending_nmi: bool,
}

impl Drop for RunRegistryGuard {
    fn drop(&mut self) {
        let mut worlds = WORLDS.lock();
        let Some(world) = worlds.get_mut(&self.world_id) else {
            return;
        };
        world.active_runs = world.active_runs.saturating_sub(1);
        let Some(slot) = world.vcpus.iter_mut().find(|slot| slot.id == self.vcpu_id) else {
            return;
        };
        slot.in_guest = false;
        slot.regs = self.regs;
        slot.guest = self.guest;
        if self.pending_cpu.is_some() {
            slot.pending_cpu = self.pending_cpu.take();
        }
        slot.pending_nmi |= self.pending_nmi;
        if let Some(hardware) = self.hardware.take() {
            slot.tsc_offset = hardware.tsc_offset();
            slot.hardware = Some(hardware);
        }
    }
}

/// Locks every APIC in stable world order for device-line replication.
fn lock_apics(apics: &[Arc<SpinLock<LocalApic>>]) -> Vec<SpinLockGuard<'_, LocalApic>> {
    apics.iter().map(|apic| apic.lock()).collect()
}

/// Builds the real-mode register block of an AP after INIT or STARTUP.
///
/// `rip` is the physical entry (`vector << 12` for a STARTUP IPI); the flat
/// real-mode CS base is zero in this model. `CR0.NE` and `CR4.VMXE` satisfy
/// the VM-entry fixed bits on unrestricted-guest CPUs.
fn real_mode_regs(rip: u64) -> VmmRegs {
    VmmRegs {
        abi_version: strat9_abi::vmm::VMM_ABI_VERSION,
        rip,
        rsp: 0,
        rflags: 0x2,
        cr0: 0x20,
        cr3: 0,
        cr4: 0x2000,
        efer: 0,
        ..Default::default()
    }
}

/// Applies any pending INIT/STARTUP to a vCPU slot before it enters a guest.
fn apply_pending_smp(slot: &mut VcpuSlot) {
    let rsp = slot.regs.rsp;
    if slot.smp_init_pending {
        slot.regs = real_mode_regs(0xFFFF0);
        slot.regs.rsp = rsp;
        slot.guest = None;
        slot.pending_cpu = None;
        slot.smp_init_pending = false;
        slot.pending_nmi = false;
    }
    if let Some(vector) = slot.smp_startup_pending.take() {
        slot.regs = real_mode_regs(u64::from(vector) << 12);
        slot.regs.rsp = rsp;
        slot.guest = None;
        slot.pending_cpu = None;
        slot.pending_nmi = false;
    }
}

/// Delivers one ICR write issued by `source_vcpu` across the world's vCPUs.
///
/// Fixed/lowest-priority vectors are injected into the target local APICs;
/// NMI, INIT and STARTUP update the target vCPU slots. An accepted STARTUP
/// wakes the target vCPU task once so a policy or guest OS can run the AP.
fn deliver_guest_ipi(world_id: u64, source_vcpu: u64, icr_low: u32, icr_high: u32) {
    let now = crate::arch::x86_64::rdtsc();
    let (actions, apics) = {
        let mut worlds = WORLDS.lock();
        let Some(world) = worlds.get_mut(&world_id) else {
            return;
        };
        let Some(source_slot) = world.vcpus.iter().find(|slot| slot.id == source_vcpu) else {
            return;
        };
        let source = source_slot.apic_id as u8;
        let actions = smp_ipi::decode_icr(&mut world.smp, source, icr_low, icr_high, now);
        let apics = Arc::clone(&world.apics);
        (actions, apics)
    };
    if actions.is_empty() {
        return;
    }
    // Local-APIC side: inject vectors and reset APICs on asserted INIT.
    {
        let mut guards = lock_apics(&apics);
        let mut copies: Vec<LocalApic> = guards.iter().map(|guard| **guard).collect();
        for action in actions.iter() {
            smp_ipi::apply_apic_action(action, &mut copies);
        }
        for (guard, copy) in guards.iter_mut().zip(copies) {
            **guard = copy;
        }
    }
    let mut wakes: Vec<Arc<WaitQueue>> = Vec::new();
    {
        let mut worlds = WORLDS.lock();
        let Some(world) = worlds.get_mut(&world_id) else {
            return;
        };
        for action in actions.iter() {
            match action {
                IpiAction::Inject { target, .. } => {
                    if let Some(slot) = world
                        .vcpus
                        .iter_mut()
                        .find(|slot| slot.apic_id as u8 == target)
                    {
                        if slot.auto_sched.on_interrupt() {
                            wakes.push(Arc::clone(&slot.run_wait));
                        }
                    }
                }
                IpiAction::Nmi { target } => {
                    if let Some(slot) = world
                        .vcpus
                        .iter_mut()
                        .find(|slot| slot.apic_id as u8 == target)
                    {
                        slot.pending_nmi = true;
                        if slot.auto_sched.on_interrupt() {
                            wakes.push(Arc::clone(&slot.run_wait));
                        }
                    }
                }
                IpiAction::Init {
                    target,
                    level_assert: true,
                } => {
                    if let Some(slot) = world
                        .vcpus
                        .iter_mut()
                        .find(|slot| slot.apic_id as u8 == target)
                    {
                        slot.auto_sched.init();
                        slot.smp_init_pending = true;
                        slot.smp_startup_pending = None;
                        if !slot.in_guest && !slot.run_in_flight {
                            apply_pending_smp(slot);
                        }
                    }
                }
                IpiAction::Startup { target, vector } => {
                    if let Some(slot) = world
                        .vcpus
                        .iter_mut()
                        .find(|slot| slot.apic_id as u8 == target)
                    {
                        slot.auto_sched.start();
                        slot.smp_startup_pending = Some(vector);
                        if !slot.in_guest && !slot.run_in_flight {
                            apply_pending_smp(slot);
                        }
                        if slot.task.is_some() {
                            wakes.push(Arc::clone(&slot.run_wait));
                        }
                    }
                }
                _ => {}
            }
        }
    }
    for wake in wakes {
        wake.wake_all();
    }
}

fn clamp_i8(value: i32) -> i8 {
    if value > i8::MAX as i32 {
        i8::MAX
    } else if value < i8::MIN as i32 {
        i8::MIN
    } else {
        value as i8
    }
}

/// Injects one key transition (set-1 scancode, `down` make/break) into the
/// virtio keyboard when its driver is ready, else into the PS/2 controller.
fn emit_display_key(machine: &mut Machine, raw: u16, down: bool) -> bool {
    let devices = machine.devices_mut();
    if devices.virtio_keyboard.ready() {
        let Some(key) = display::scancode_to_linux_key(raw) else {
            return false;
        };
        devices
            .virtio_keyboard
            .push_event(vi::EV_KEY, key, if down { 1 } else { 0 });
        devices.virtio_keyboard.push_event(vi::EV_SYN, 0, 0);
        return true;
    }
    let scan = (raw & 0xFF) as u8;
    if scan == 0 {
        return false;
    }
    // Webadmin sends un-prefixed arrow make codes (0x48/0x50/0x4B/0x4D);
    // only emit an E0 prefix when the caller supplied one.
    if ((raw >> 8) & 0xFF) == 0xE0 {
        devices.keyboard.push_scancode(0xE0);
    }
    devices
        .keyboard
        .push_scancode(if down { scan } else { scan | 0x80 });
    true
}

/// Applies one queued display input event to the guest device model.
///
/// Scope: v1 x86 BIOS guests use PS/2 (8042) relative mouse and, when a Linux
/// guest binds virtio-input, the virtio keyboard/tablet. Absolute pointer
/// motion without a ready virtio tablet is ignored (dx/dy = 0, documented)
/// while its buttons still go to the PS/2 mouse. The wheel delta is ignored.
/// VGA planar/mode 13h and Linux absolute-pointer phases are out of this
/// batch (see display.rs).
fn apply_display_event(
    machine: &mut Machine,
    pressed: &mut Vec<u16>,
    buttons: &mut u8,
    event: VmmDisplayInputEvent,
) {
    match event.kind {
        VMM_DISPLAY_INPUT_KEY => {
            let down = event.flags & 0x01 != 0;
            let raw = event.code;
            if down {
                if emit_display_key(machine, raw, true) {
                    let _ = display::pressed_insert(pressed, raw, 64);
                }
            } else {
                let _ = emit_display_key(machine, raw, false);
                display::pressed_remove(pressed, raw);
            }
        }
        VMM_DISPLAY_INPUT_POINTER => {
            let absolute = event.flags & 0x01 != 0;
            let new_buttons = display::pointer_button_bits(event.flags);
            if absolute && machine.devices().virtio_tablet.ready() {
                let devices = machine.devices_mut();
                let ax = display::pointer_to_absolute_axis(event.x) as i32;
                let ay = display::pointer_to_absolute_axis(event.y) as i32;
                devices.virtio_tablet.push_event(vi::EV_ABS, vi::ABS_X, ax);
                devices.virtio_tablet.push_event(vi::EV_ABS, vi::ABS_Y, ay);
                let changed = *buttons ^ new_buttons;
                if changed & 0x01 != 0 {
                    devices.virtio_tablet.push_event(
                        vi::EV_KEY,
                        vi::BTN_LEFT,
                        if new_buttons & 0x01 != 0 { 1 } else { 0 },
                    );
                }
                if changed & 0x02 != 0 {
                    devices.virtio_tablet.push_event(
                        vi::EV_KEY,
                        vi::BTN_RIGHT,
                        if new_buttons & 0x02 != 0 { 1 } else { 0 },
                    );
                }
                if changed & 0x04 != 0 {
                    devices.virtio_tablet.push_event(
                        vi::EV_KEY,
                        vi::BTN_MIDDLE,
                        if new_buttons & 0x04 != 0 { 1 } else { 0 },
                    );
                }
                devices.virtio_tablet.push_event(vi::EV_SYN, 0, 0);
                *buttons = new_buttons;
                return;
            }
            let (dx, dy) = if absolute {
                (0, 0)
            } else {
                (clamp_i8(event.x), clamp_i8(event.y))
            };
            machine
                .devices_mut()
                .keyboard
                .push_mouse_state(dx, dy, new_buttons);
            *buttons = new_buttons;
        }
        VMM_DISPLAY_INPUT_RELEASE_ALL => {
            let codes = display::pressed_release_all(pressed);
            for raw in codes {
                let _ = emit_display_key(machine, raw, false);
            }
            let old_buttons = *buttons;
            if machine.devices().virtio_tablet.ready() {
                if old_buttons != 0 {
                    let devices = machine.devices_mut();
                    if old_buttons & 0x01 != 0 {
                        devices.virtio_tablet.push_event(vi::EV_KEY, vi::BTN_LEFT, 0);
                    }
                    if old_buttons & 0x02 != 0 {
                        devices.virtio_tablet.push_event(vi::EV_KEY, vi::BTN_RIGHT, 0);
                    }
                    if old_buttons & 0x04 != 0 {
                        devices.virtio_tablet.push_event(vi::EV_KEY, vi::BTN_MIDDLE, 0);
                    }
                    devices.virtio_tablet.push_event(vi::EV_SYN, 0, 0);
                }
            } else if old_buttons != 0 {
                machine
                    .devices_mut()
                    .keyboard
                    .push_mouse_state(0, 0, 0);
            }
            *buttons = 0;
        }
        _ => {}
    }
}

/// Moves queued input to the device model and routes lines to every vCPU.
fn prepare_run_devices<V: VcpuOps>(
    runtime: &SpinLock<WorldRuntime>,
    apics: &[Arc<SpinLock<LocalApic>>],
    current_apic: usize,
    hardware: &mut V,
) {
    let mut runtime_guard = runtime.lock();
    let WorldRuntime {
        machine,
        pending_console_input,
        pending_serial_input,
        display_input,
        display_pressed,
        display_buttons,
        ..
    } = &mut *runtime_guard;
    let input = core::mem::take(pending_console_input);
    if !input.is_empty() {
        machine.devices_mut().console.push_input(&input);
    }
    while !pending_serial_input.is_empty() {
        // The UART receive FIFO accepts a bounded prefix; the remainder
        // waits for the next RUN slice.
        let accepted = machine.push_serial_input(pending_serial_input);
        if accepted == 0 {
            break;
        }
        pending_serial_input.drain(..accepted);
    }
    let display_events = core::mem::take(display_input);
    for event in &display_events {
        apply_display_event(machine, display_pressed, display_buttons, *event);
    }
    let frames = core::mem::take(&mut runtime_guard.pending_frames);
    for frame in &frames {
        runtime_guard.machine.push_network_frame(frame);
    }

    // Service the device queues first: pending input/frames may raise a new
    // device interrupt line.
    // SAFETY: control block loaded, guest inactive.
    unsafe {
        runtime_guard.machine.service_device_queues(hardware);
    }
    if runtime_guard
        .machine
        .devices()
        .any_interrupt_line_asserted()
    {
        // Take every APIC, in stable order, from snapshot through write-back
        // so an external injection cannot be lost.
        let mut guards = lock_apics(apics);
        let mut copies: Vec<LocalApic> = guards.iter().map(|guard| **guard).collect();
        runtime_guard
            .machine
            .sync_device_interrupts(&mut copies, current_apic);
        for (guard, copy) in guards.iter_mut().zip(copies) {
            **guard = copy;
        }
    } else {
        // No line is asserted: lowering the lines cannot inject anything, so
        // the APICs need not be locked or copied at all.
        let mut empty: [LocalApic; 0] = [];
        runtime_guard
            .machine
            .sync_device_interrupts(&mut empty, current_apic);
    }
}

/// Appends bytes to the bounded console-output queue of a world.
fn push_console_output(queue: &mut Vec<u8>, bytes: &[u8]) {
    queue.extend_from_slice(bytes);
    if queue.len() > MAX_CONSOLE_OUTPUT {
        let excess = queue.len() - MAX_CONSOLE_OUTPUT;
        queue.drain(..excess);
    }
}

/// Queues console input for a world.
///
/// The bytes are delivered to the guest's receive queue at the next `RUN`;
/// this is the entry point of a console scheme.
pub fn push_console_input(world_id: u64, bytes: &[u8]) -> Result<usize, ()> {
    let runtime = {
        let worlds = WORLDS.lock();
        Arc::clone(&worlds.get(&world_id).ok_or(())?.runtime)
    };
    let mut runtime = runtime.lock();
    let room = MAX_CONSOLE_PENDING.saturating_sub(runtime.pending_console_input.len());
    let count = core::cmp::min(room, bytes.len());
    runtime
        .pending_console_input
        .extend_from_slice(&bytes[..count]);
    runtime
        .pending_serial_input
        .extend_from_slice(&bytes[..count]);
    // shortcut: a guest that never reads COM1 must not stall virtio input, so
    // the serial backlog drops its oldest bytes; track the guest's active
    // console if COM1 ever needs backpressure.
    let excess = runtime
        .pending_serial_input
        .len()
        .saturating_sub(MAX_CONSOLE_PENDING);
    runtime.pending_serial_input.drain(..excess);
    Ok(count)
}

/// Takes the console input queued for a world.
///
/// A DOS world has no virtio console: its runner turns these host bytes into
/// PS/2 scancodes and types them into the guest keyboard, so `vm send <id>`
/// drives the DOS prompt of a live session.
pub fn take_console_input(world_id: u64) -> Vec<u8> {
    let runtime = {
        let worlds = WORLDS.lock();
        match worlds.get(&world_id) {
            Some(world) => Arc::clone(&world.runtime),
            None => return Vec::new(),
        }
    };
    let mut runtime = runtime.lock();
    runtime.pending_serial_input.clear();
    core::mem::take(&mut runtime.pending_console_input)
}

/// Replaces the console-output snapshot of a world.
///
/// A DOS world has no virtio console, so its runner publishes the current VGA
/// text here: a following `vm console <id>` then shows the screen.
pub fn set_console_output(world_id: u64, bytes: &[u8]) -> Result<(), ()> {
    let runtime = {
        let worlds = WORLDS.lock();
        Arc::clone(&worlds.get(&world_id).ok_or(())?.runtime)
    };
    let mut runtime = runtime.lock();
    runtime.console_output.clear();
    push_console_output(&mut runtime.console_output, bytes);
    Ok(())
}

/// Takes the device model out of a world.
///
/// The DOS session runner keeps it while the guest runs, so the 8259/8254/8042
/// and the block device keep their state between two shell commands.
pub fn take_machine(world_id: u64) -> Option<Machine> {
    let worlds = WORLDS.lock();
    let world = worlds.get(&world_id)?;
    let mut runtime = world.runtime.lock();
    if world.closing
        || world.active_runs != 0
        || runtime.machine_checked_out
        || migration_blocks_mutations(world)
    {
        return None;
    }
    runtime.machine_checked_out = true;
    Some(core::mem::replace(&mut runtime.machine, Machine::new()))
}

/// Puts the device model back into its world. Returns `false` if it vanished.
pub fn store_machine(world_id: u64, machine: Machine) -> bool {
    let wakes = {
        let worlds = WORLDS.lock();
        let Some(world) = worlds.get(&world_id) else {
            return false;
        };
        let mut runtime = world.runtime.lock();
        if !runtime.machine_checked_out {
            return false;
        }
        if migration_blocks_mutations(world) {
            return false;
        }
        runtime.machine = machine;
        runtime.machine_checked_out = false;
        vcpu_run_waiters(world)
    };
    wake_waiters(wakes);
    true
}

/// Drains console output of a world into `out`.
///
/// Returns the number of bytes copied (0 when nothing is pending).
pub fn read_console_output(world_id: u64, out: &mut [u8]) -> Result<usize, ()> {
    let runtime = {
        let worlds = WORLDS.lock();
        Arc::clone(&worlds.get(&world_id).ok_or(())?.runtime)
    };
    let mut runtime = runtime.lock();
    let count = core::cmp::min(out.len(), runtime.console_output.len());
    out[..count].copy_from_slice(&runtime.console_output[..count]);
    runtime.console_output.drain(..count);
    Ok(count)
}

/// Reads guest bytes at `gpa` without taking `world.memory` or requiring the
/// world to be stopped (`active_runs == 0`).
///
/// Returns `None` when the world has no guest memory or any page of the range
/// is unmapped. A read crossing a 4 KiB page boundary translates each page.
fn read_guest_bytes(world: &World, gpa: u64, out: &mut [u8]) -> Option<()> {
    let memory = world.memory.as_ref()?;
    let mut offset = 0usize;
    while offset < out.len() {
        let address = gpa.checked_add(offset as u64)?;
        let page_offset = (address & (PAGE_SIZE - 1)) as usize;
        let chunk = core::cmp::min(out.len() - offset, (PAGE_SIZE as usize) - page_offset);
        let hpa = memory.translate(address)?;
        // SAFETY: `hpa` belongs to a frame reserved for this world and is
        // mapped through the HHDM; `chunk` stays inside one page.
        unsafe {
            core::ptr::copy_nonoverlapping(
                crate::memory::phys_to_virt(hpa) as *const u8,
                out[offset..].as_mut_ptr(),
                chunk,
            );
        }
        offset += chunk;
    }
    Some(())
}

/// Resolves the device-model runtime of a live world.
fn display_runtime(world_id: u64) -> Result<Arc<SpinLock<WorldRuntime>>, VmError> {
    let worlds = WORLDS.lock();
    let world = worlds.get(&world_id).ok_or(VmError::Unknown)?;
    if world.closing {
        return Err(VmError::Unknown);
    }
    Ok(Arc::clone(&world.runtime))
}

/// Outcome of reading the current guest display source.
enum DisplaySyncSource {
    Pixels {
        width: u32,
        height: u32,
        stride: u32,
        tiles: Vec<u64>,
    },
    Text {
        raw: Vec<u8>,
        cursor_raw: [u8; 2],
        cells_available: bool,
        cursor_available: bool,
    },
    Off,
}

/// VGA pixel state copied from the device model before hashing.
///
/// The copy is taken while the runtime lock is held, then released so the
/// 64x64 tile hashing and palette conversion run without that lock.
enum VgaRenderSnapshot {
    Off,
    Mode13h {
        pixels: Vec<u8>,
        palette: [u8; 768],
    },
    Planar {
        width: u16,
        height: u16,
        bytes_per_row: usize,
        planes: Vec<u8>,
        palette: [u8; 768],
        attribute_palette: [u8; 16],
        color_plane_enable: u8,
    },
}

/// Copies the active VGA pixel window into a render snapshot.
fn snapshot_vga_pixels(
    devices: &super::emulate::Devices,
    palette: [u8; 768],
) -> VgaRenderSnapshot {
    if let Some((width, height)) = devices.vga.planar_geometry() {
        let bytes_per_row = (usize::from(width) + 7) / 8;
        let plane_bytes = bytes_per_row * usize::from(height);
        let mut planes = Vec::with_capacity(plane_bytes * 4);
        for plane in 0..4usize {
            for offset in 0..plane_bytes {
                planes.push(devices.vga.plane_byte(plane, offset as u32));
            }
        }
        let mut attribute_palette = [0u8; 16];
        for (index, entry) in attribute_palette.iter_mut().enumerate() {
            *entry = devices.vga.attribute_color(index as u8);
        }
        VgaRenderSnapshot::Planar {
            width,
            height,
            bytes_per_row,
            planes,
            palette,
            attribute_palette,
            color_plane_enable: devices.vga.color_plane_enable(),
        }
    } else if devices.vga.mode_13h() {
        let count = usize::from(VGA_MODE13H_WIDTH) * usize::from(VGA_MODE13H_HEIGHT);
        let mut pixels = Vec::with_capacity(count);
        for index in 0..count {
            pixels.push(devices.vga.linear_byte(index as u32));
        }
        VgaRenderSnapshot::Mode13h { pixels, palette }
    } else {
        VgaRenderSnapshot::Off
    }
}

/// Hashes XRGB8888 rows returned by `fill_row` into 64x64 tile hashes.
fn hash_xrgb_rows<F>(width: u32, height: u32, mut fill_row: F) -> Option<Vec<u64>>
where
    F: FnMut(u32, &mut [u8]) -> Option<()>,
{
    if width == 0
        || height == 0
        || width > display::MAX_PIXEL_WIDTH
        || height > display::MAX_PIXEL_HEIGHT
    {
        return None;
    }
    let tiles_x = (width + display::PIXEL_TILE - 1) / display::PIXEL_TILE;
    let tiles_y = (height + display::PIXEL_TILE - 1) / display::PIXEL_TILE;
    let count = (tiles_x as usize).checked_mul(tiles_y as usize)?;
    if count == 0 || count > display::MAX_PIXEL_TILES {
        return None;
    }
    let mut hashes = alloc::vec![display::HASH_OFFSET; count];
    let row_len = (width as usize).checked_mul(4)?;
    let mut row = alloc::vec![0u8; row_len];
    for y in 0..height {
        fill_row(y, &mut row)?;
        let ty = y / display::PIXEL_TILE;
        for tx in 0..tiles_x {
            let px = tx * display::PIXEL_TILE;
            let pixels_here = core::cmp::min(display::PIXEL_TILE, width - px) as usize;
            let start = (px as usize) * 4;
            let end = start + pixels_here * 4;
            let index = (ty * tiles_x + tx) as usize;
            hashes[index] = display::hash_bytes(hashes[index], &row[start..end]);
        }
    }
    Some(hashes)
}

/// Hashes the VGA mode 13h 320x200 indexed framebuffer snapshot.
fn hash_vga_mode13h(pixels: &[u8], palette: &[u8; 768]) -> Option<Vec<u64>> {
    let width = u32::from(VGA_MODE13H_WIDTH);
    let height = u32::from(VGA_MODE13H_HEIGHT);
    if pixels.len() < (width as usize).checked_mul(height as usize)? {
        return None;
    }
    hash_xrgb_rows(width, height, |y, row| {
        let base = (y as usize) * (width as usize);
        for x in 0..width as usize {
            let bytes = display::decode_indexed_pixel(pixels[base + x], palette).to_le_bytes();
            row[x * 4..x * 4 + 4].copy_from_slice(&bytes);
        }
        Some(())
    })
}

/// Hashes a 16-color planar VGA snapshot using the attribute and DAC palettes.
fn hash_vga_planar(
    width: u16,
    height: u16,
    bytes_per_row: usize,
    planes: &[u8],
    palette: &[u8; 768],
    attribute_palette: &[u8; 16],
    color_plane_enable: u8,
) -> Option<Vec<u64>> {
    let plane_bytes = bytes_per_row.checked_mul(usize::from(height))?;
    if planes.len() < plane_bytes.checked_mul(4)? {
        return None;
    }
    let width_u32 = u32::from(width);
    hash_xrgb_rows(width_u32, u32::from(height), |y, row| {
        let row_base = (y as usize) * bytes_per_row;
        for x in 0..width_u32 {
            let byte_index = row_base + (x >> 3) as usize;
            let plane_bytes_at = [
                planes[byte_index],
                planes[plane_bytes + byte_index],
                planes[2 * plane_bytes + byte_index],
                planes[3 * plane_bytes + byte_index],
            ];
            let pixel = display::planar_pixel_xrgb(
                plane_bytes_at,
                display::planar_bit(x),
                color_plane_enable,
                attribute_palette,
                palette,
            );
            let offset = (x as usize) * 4;
            row[offset..offset + 4].copy_from_slice(&pixel.to_le_bytes());
        }
        Some(())
    })
}

/// Hashes the visible framebuffer into 64x64 tile hashes.
///
/// The fixed LFB window is read through `read_guest_bytes` without taking
/// `world.memory`; an unmapped window returns `None`. Visible content is
/// assumed to start at `cfg.base` (the VBE model validates offsets but
/// `LfbConfig` does not expose `x_offset`/`y_offset`, always zero for the
/// modes supported in v1). Indexed 8 bpp rows are expanded to XRGB8888 with
/// `palette` before hashing so palette changes invalidate the tiles.
fn hash_lfb(world: &World, cfg: &LfbConfig, palette: &[u8; 768]) -> Option<Vec<u64>> {
    let indexed = cfg.format == PixelFormat::Indexed8;
    let bpp_bytes = cfg.format.bytes_per_pixel() as usize;
    let width = cfg.width as u32;
    let height = cfg.height as u32;
    if width == 0
        || height == 0
        || width > display::MAX_PIXEL_WIDTH
        || height > display::MAX_PIXEL_HEIGHT
    {
        return None;
    }
    let tiles_x = (width + display::PIXEL_TILE - 1) / display::PIXEL_TILE;
    let tiles_y = (height + display::PIXEL_TILE - 1) / display::PIXEL_TILE;
    let count = (tiles_x as usize).checked_mul(tiles_y as usize)?;
    if count == 0 || count > display::MAX_PIXEL_TILES {
        return None;
    }
    let mut hashes = alloc::vec![display::HASH_OFFSET; count];
    let row_len = (width as usize).checked_mul(bpp_bytes)?;
    let mut row_buf = alloc::vec![0u8; row_len];
    let mut row_xrgb = if indexed {
        alloc::vec![0u8; (width as usize) * 4]
    } else {
        Vec::new()
    };
    let hash_bpp = if indexed { 4 } else { bpp_bytes };
    for y in 0..height {
        let gpa = (cfg.base as u64)
            .checked_add((y as u64).checked_mul(cfg.stride as u64)?)?;
        read_guest_bytes(world, gpa, &mut row_buf)?;
        let row: &[u8] = if indexed {
            for (pixel, index) in row_buf.iter().enumerate() {
                let bytes = display::decode_indexed_pixel(*index, palette).to_le_bytes();
                row_xrgb[pixel * 4..pixel * 4 + 4].copy_from_slice(&bytes);
            }
            &row_xrgb
        } else {
            &row_buf
        };
        let ty = y / display::PIXEL_TILE;
        for tx in 0..tiles_x {
            let px = tx * display::PIXEL_TILE;
            let pixels_here = core::cmp::min(display::PIXEL_TILE, width - px) as usize;
            let start = (px as usize) * hash_bpp;
            let end = start + pixels_here * hash_bpp;
            let index = (ty * tiles_x + tx) as usize;
            hashes[index] = display::hash_bytes(hashes[index], &row[start..end]);
        }
    }
    Some(hashes)
}

/// Reads the 80x25 text grid and BDA cursor into a display sync source.
fn read_text_source(world: &World) -> DisplaySyncSource {
    let mut raw =
        alloc::vec![0u8; (VGA_TEXT_COLS as usize) * (VGA_TEXT_ROWS as usize) * 2];
    let mut cursor_raw = [0u8; 2];
    let cells_available = read_guest_bytes(world, VGA_TEXT_GPA, &mut raw).is_some();
    let cursor_available = cells_available
        && read_guest_bytes(world, BDA_CURSOR_GPA, &mut cursor_raw).is_some();
    DisplaySyncSource::Text {
        raw,
        cursor_raw,
        cells_available,
        cursor_available,
    }
}

/// Synchronizes the display model of a world from its guest memory.
///
/// Preference order: VBE (`vbe::config`), then a planar 16-color VGA mode
/// (`vga.planar_geometry`), then VGA mode 13h (`vga.mode_13h`), then the
/// 80x25 VGA text grid at GPA `0xB8000`. VBE hashes the fixed `LFB_BASE`
/// window in 64x64 tiles; VGA modes read the device model (not `0xA0000`,
/// now an unmapped aperture trap) and convert indexed/planar pixels through
/// the attribute and DAC palettes. A VBE config whose LFB is unmapped puts
/// the model OFF.
///
/// Scope: v1 targets x86 16/32-bit BIOS guests (text, VBE, mode 13h and
/// planar 16-color modes within the 1024x768 framebuffer bounds);
/// Windows/UEFI/OVMF are out of scope. Lock order is WORLDS -> runtime; the
/// runtime lock is held only to copy the VGA snapshot/palette and released
/// before hashing. No full XRGB framebuffer is kept in the kernel.
pub fn sync_display_text(world_id: u64) -> Result<(), VmError> {
    let (runtime, source) = {
        let worlds = WORLDS.lock();
        let world = worlds.get(&world_id).ok_or(VmError::Unknown)?;
        if world.closing {
            return Err(VmError::Unknown);
        }
        let runtime = Arc::clone(&world.runtime);
        let (vbe_cfg, palette, vga_snapshot) = {
            let rt = runtime.lock();
            let devices = rt.machine.devices();
            let cfg = devices.vbe.config();
            let palette = devices.vga.palette_rgb();
            let vga_snapshot = if cfg.is_none() {
                snapshot_vga_pixels(devices, palette)
            } else {
                VgaRenderSnapshot::Off
            };
            (cfg, palette, vga_snapshot)
        };
        let source = if let Some(cfg) = vbe_cfg {
            match hash_lfb(world, &cfg, &palette) {
                Some(tiles) => DisplaySyncSource::Pixels {
                    width: cfg.width as u32,
                    height: cfg.height as u32,
                    stride: (cfg.width as u32).saturating_mul(4),
                    tiles,
                },
                None => DisplaySyncSource::Off,
            }
        } else {
            match vga_snapshot {
                VgaRenderSnapshot::Mode13h { pixels, palette } => {
                    match hash_vga_mode13h(&pixels, &palette) {
                        Some(tiles) => DisplaySyncSource::Pixels {
                            width: u32::from(VGA_MODE13H_WIDTH),
                            height: u32::from(VGA_MODE13H_HEIGHT),
                            stride: u32::from(VGA_MODE13H_WIDTH).saturating_mul(4),
                            tiles,
                        },
                        None => read_text_source(world),
                    }
                }
                VgaRenderSnapshot::Planar {
                    width,
                    height,
                    bytes_per_row,
                    planes,
                    palette,
                    attribute_palette,
                    color_plane_enable,
                } => match hash_vga_planar(
                    width,
                    height,
                    bytes_per_row,
                    &planes,
                    &palette,
                    &attribute_palette,
                    color_plane_enable,
                ) {
                    Some(tiles) => DisplaySyncSource::Pixels {
                        width: u32::from(width),
                        height: u32::from(height),
                        stride: u32::from(width).saturating_mul(4),
                        tiles,
                    },
                    None => read_text_source(world),
                },
                VgaRenderSnapshot::Off => read_text_source(world),
            }
        };
        (runtime, source)
    };
    let mut runtime = runtime.lock();
    match source {
        DisplaySyncSource::Pixels {
            width,
            height,
            stride,
            tiles,
        } => {
            runtime
                .display
                .sync_pixels(width, height, stride, &tiles);
        }
        DisplaySyncSource::Text {
            raw,
            cursor_raw,
            cells_available,
            cursor_available,
        } => {
            let (cursor_x, cursor_y, cursor_visible) = if cursor_available {
                let word = u16::from_le_bytes(cursor_raw);
                let x = word & 0xFF;
                let y = word >> 8;
                let visible = (x as u32) < VGA_TEXT_COLS && (y as u32) < VGA_TEXT_ROWS;
                (x, y, visible)
            } else {
                (0, 0, false)
            };
            let mut cells = Vec::with_capacity(raw.len() / 2);
            if cells_available {
                for pair in raw.chunks_exact(2) {
                    cells.push(u16::from_le_bytes([pair[0], pair[1]]));
                }
            }
            if cells_available {
                runtime
                    .display
                    .sync_text(&cells, cursor_x, cursor_y, cursor_visible);
            } else {
                runtime.display.set_off();
            }
        }
        DisplaySyncSource::Off => runtime.display.set_off(),
    }
    Ok(())
}

/// Fills the display snapshot of a world (`SYS_VMM_DISPLAY_INFO`).
///
/// Synchronizes from guest memory first; the pending dirty rectangles are
/// reported once and then drained. An unmapped framebuffer yields mode `OFF`
/// with no rectangles.
pub fn display_info(world_id: u64, out: &mut VmmDisplayInfo) -> Result<(), VmError> {
    sync_display_text(world_id)?;
    let runtime = display_runtime(world_id)?;
    let mut runtime = runtime.lock();
    let mut info = runtime.display.info();
    // The absolute-pointer capability is dynamic: it appears once the guest
    // driver has initialized the virtio tablet (DRIVER_OK).
    if runtime.machine.devices().virtio_tablet.ready() {
        info.flags |= VMM_DISPLAY_FLAG_ABSOLUTE;
    }
    *out = info;
    let _ = runtime.display.take_update();
    Ok(())
}

/// Validated pixel rectangle window shared by the VBE and VGA readers.
struct PixelRectWindow {
    row_width: usize,
    start_pixel: usize,
    skip: usize,
    count: usize,
    end_pixel: usize,
}

/// Validates a display read rectangle and computes its pixel window.
fn pixel_rect_window(
    req: &VmmDisplayReadRequest,
    model_width: u32,
    model_height: u32,
    limit: usize,
) -> Option<PixelRectWindow> {
    let width = req.width;
    let height = req.height;
    if width == 0 || height == 0 {
        return None;
    }
    let right = req.x.checked_add(width)?;
    let bottom = req.y.checked_add(height)?;
    if right > model_width || bottom > model_height {
        return None;
    }
    let total_pixels = (width as usize).checked_mul(height as usize)?;
    let total_bytes = total_pixels.checked_mul(4)?;
    let offset = req.offset as usize;
    if offset >= total_bytes {
        return None;
    }
    let count = core::cmp::min(limit, total_bytes - offset);
    let start_pixel = offset / 4;
    let skip = offset % 4;
    let end_pixel = if count == 0 {
        start_pixel
    } else {
        (offset + count + 3) / 4
    };
    Some(PixelRectWindow {
        row_width: width as usize,
        start_pixel,
        skip,
        count,
        end_pixel,
    })
}

/// Copies a bounded byte range of a pixel rectangle, converting from the
/// guest LFB layout to XRGB8888 (`out` is byte-addressed and may start in
/// the middle of a pixel).
fn read_pixel_rect(
    world: &World,
    cfg: &LfbConfig,
    palette: &[u8; 768],
    req: &VmmDisplayReadRequest,
    model_width: u32,
    model_height: u32,
    out: &mut [u8],
    limit: usize,
) -> Option<usize> {
    if cfg.width as u32 != model_width || cfg.height as u32 != model_height {
        return None;
    }
    let window = pixel_rect_window(req, model_width, model_height, limit)?;
    if window.count == 0 {
        return Some(0);
    }
    let src_bpp = cfg.format.bytes_per_pixel() as usize;
    let mut pixels: Vec<u32> = Vec::with_capacity(window.end_pixel - window.start_pixel);
    let row_bytes = window.row_width.checked_mul(src_bpp)?;
    let mut src_row = alloc::vec![0u8; row_bytes];
    let first_row = window.start_pixel / window.row_width;
    let last_row = (window.end_pixel - 1) / window.row_width;
    for row in first_row..=last_row {
        let row_first = row * window.row_width;
        let row_end = row_first + window.row_width;
        let p0 = core::cmp::max(window.start_pixel, row_first) - row_first;
        let p1 = core::cmp::min(window.end_pixel, row_end) - row_first;
        if p1 <= p0 {
            continue;
        }
        let gy = req.y as usize + row;
        let gx = req.x as usize + p0;
        let gpa = (cfg.base as u64)
            .checked_add((gy as u64).checked_mul(cfg.stride as u64)?)?
            .checked_add((gx as u64).checked_mul(src_bpp as u64)?)?;
        let len = (p1 - p0) * src_bpp;
        let slice = &mut src_row[..len];
        read_guest_bytes(world, gpa, slice)?;
        for chunk in slice.chunks_exact(src_bpp) {
            pixels.push(display::decode_source_pixel_with_palette(
                chunk,
                cfg.format.bpp(),
                palette,
            )?);
        }
    }
    display::copy_pixel_bytes(&pixels, window.skip, &mut out[..window.count])
}

/// Pixel source used by [`display_read`] for the VGA device model.
enum VgaReadSource {
    Mode13h {
        palette: [u8; 768],
    },
    Planar {
        width: u16,
        height: u16,
        attribute_palette: [u8; 16],
        color_plane_enable: u8,
        palette: [u8; 768],
    },
}

/// Copies a bounded rectangle from the VGA device model, converting pixels
/// through the attribute/DAC palettes. Used with the runtime lock held for a
/// bounded (`VMM_DISPLAY_MAX_READ`, <= 64 KiB) rectangle; no full framebuffer
/// copy is allocated.
fn read_vga_pixel_rect(
    vga: &Vga,
    source: &VgaReadSource,
    req: &VmmDisplayReadRequest,
    model_width: u32,
    model_height: u32,
    out: &mut [u8],
    limit: usize,
) -> Option<usize> {
    let (source_width, source_height, palette, planar) = match source {
        VgaReadSource::Mode13h { palette } => (
            u32::from(VGA_MODE13H_WIDTH),
            u32::from(VGA_MODE13H_HEIGHT),
            palette,
            None,
        ),
        VgaReadSource::Planar {
            width,
            height,
            attribute_palette,
            color_plane_enable,
            palette,
        } => (
            u32::from(*width),
            u32::from(*height),
            palette,
            Some((attribute_palette, *color_plane_enable)),
        ),
    };
    if source_width != model_width || source_height != model_height {
        return None;
    }
    let window = pixel_rect_window(req, model_width, model_height, limit)?;
    if window.count == 0 {
        return Some(0);
    }
    let first_row = window.start_pixel / window.row_width;
    let last_row = (window.end_pixel - 1) / window.row_width;
    let mut pixels: Vec<u32> = Vec::with_capacity(window.end_pixel - window.start_pixel);
    let bytes_per_row = (source_width as usize + 7) / 8;
    for row in first_row..=last_row {
        let row_first = row * window.row_width;
        let row_end = row_first + window.row_width;
        let p0 = core::cmp::max(window.start_pixel, row_first) - row_first;
        let p1 = core::cmp::min(window.end_pixel, row_end) - row_first;
        if p1 <= p0 {
            continue;
        }
        let gy = req.y as usize + row;
        let gx0 = req.x as usize + p0;
        for gx in gx0..gx0 + (p1 - p0) {
            let pixel = if let Some((attribute_palette, color_plane_enable)) = planar {
                let byte_index = gy * bytes_per_row + (gx >> 3);
                let plane_bytes = [
                    vga.plane_byte(0, byte_index as u32),
                    vga.plane_byte(1, byte_index as u32),
                    vga.plane_byte(2, byte_index as u32),
                    vga.plane_byte(3, byte_index as u32),
                ];
                display::planar_pixel_xrgb(
                    plane_bytes,
                    display::planar_bit(gx as u32),
                    color_plane_enable,
                    attribute_palette,
                    palette,
                )
            } else {
                let index = gy * usize::from(VGA_MODE13H_WIDTH) + gx;
                display::decode_indexed_pixel(vga.linear_byte(index as u32), palette)
            };
            pixels.push(pixel);
        }
    }
    display::copy_pixel_bytes(&pixels, window.skip, &mut out[..window.count])
}

/// Reads a rectangle of the display model (`SYS_VMM_DISPLAY_READ`).
///
/// Validates the display ABI version, requires `req.seq` to match the model's
/// current sequence (returns [`VmError::Busy`] otherwise, mapped to `EAGAIN`
/// by the syscall layer) and bounds the rectangle to the grid or framebuffer.
/// In text mode bytes are copied from the row-major cell payload; in pixel
/// mode XRGB8888 bytes are decoded from the guest LFB (`stride`-aware, 32/24/
/// 16/15 bpp, and 8 bpp indexed through the VGA DAC palette), from the VGA
/// device model (mode 13h or planar 16-color), rectangle row by row.
/// `req.offset` is a byte offset into the rectangle payload and may fall in
/// the middle of a cell or pixel, limited by `out.len()` and
/// [`VMM_DISPLAY_MAX_READ`].
pub fn display_read(
    world_id: u64,
    req: &VmmDisplayReadRequest,
    out: &mut [u8],
) -> Result<usize, VmError> {
    if req.abi_version != VMM_DISPLAY_ABI_VERSION || req.reserved != 0 {
        return Err(VmError::Map(MapError::InvalidRange));
    }
    let worlds = WORLDS.lock();
    let world = worlds.get(&world_id).ok_or(VmError::Unknown)?;
    if world.closing {
        return Err(VmError::Unknown);
    }
    let runtime_arc = Arc::clone(&world.runtime);
    let limit = core::cmp::min(out.len(), VMM_DISPLAY_MAX_READ as usize);
    let runtime = runtime_arc.lock();
    if req.seq != runtime.display.seq() {
        return Err(VmError::Busy);
    }
    match runtime.display.mode() {
        VMM_DISPLAY_MODE_TEXT => {
            let cells = runtime
                .display
                .read_cells(req.x, req.y, req.width, req.height)
                .ok_or(VmError::Map(MapError::InvalidRange))?;
            return crate::s9vm::display::copy_cells_bytes(
                &cells,
                req.offset as usize,
                &mut out[..limit],
            )
            .ok_or(VmError::Map(MapError::InvalidRange));
        }
        VMM_DISPLAY_MODE_PIXELS => {
            let model_width = runtime.display.width();
            let model_height = runtime.display.height();
            let devices = runtime.machine.devices();
            let palette = devices.vga.palette_rgb();
            if let Some(cfg) = devices.vbe.config() {
                drop(runtime);
                return read_pixel_rect(
                    world,
                    &cfg,
                    &palette,
                    req,
                    model_width,
                    model_height,
                    out,
                    limit,
                )
                .ok_or(VmError::Map(MapError::InvalidRange));
            }
            if let Some((width, height)) = devices.vga.planar_geometry() {
                let mut attribute_palette = [0u8; 16];
                for (index, entry) in attribute_palette.iter_mut().enumerate() {
                    *entry = devices.vga.attribute_color(index as u8);
                }
                let source = VgaReadSource::Planar {
                    width,
                    height,
                    attribute_palette,
                    color_plane_enable: devices.vga.color_plane_enable(),
                    palette,
                };
                return read_vga_pixel_rect(
                    &devices.vga,
                    &source,
                    req,
                    model_width,
                    model_height,
                    out,
                    limit,
                )
                .ok_or(VmError::Map(MapError::InvalidRange));
            }
            if devices.vga.mode_13h() {
                let source = VgaReadSource::Mode13h { palette };
                return read_vga_pixel_rect(
                    &devices.vga,
                    &source,
                    req,
                    model_width,
                    model_height,
                    out,
                    limit,
                )
                .ok_or(VmError::Map(MapError::InvalidRange));
            }
            Err(VmError::Map(MapError::InvalidRange))
        }
        _ => Err(VmError::Map(MapError::InvalidRange)),
    }
}

/// Validates one display input event against the ABI contract.
fn validate_display_input(event: &VmmDisplayInputEvent) -> Result<(), VmError> {
    let invalid = || Err(VmError::Map(MapError::InvalidRange));
    match event.kind {
        VMM_DISPLAY_INPUT_KEY => {
            if event.flags & !0x01 != 0 {
                return invalid();
            }
        }
        VMM_DISPLAY_INPUT_POINTER => {
            if event.flags & !0x1F != 0 {
                return invalid();
            }
        }
        VMM_DISPLAY_INPUT_RELEASE_ALL => {
            if event.flags != 0 {
                return invalid();
            }
        }
        _ => return invalid(),
    }
    Ok(())
}

/// Queues display input events for a world (`SYS_VMM_DISPLAY_INPUT`).
///
/// The queue is bounded by [`MAX_DISPLAY_INPUT_QUEUE`]; when full, a new
/// pointer event replaces the latest queued pointer event and other events
/// are dropped. `RELEASE_ALL` is always accepted: it clears the queue and is
/// kept as the sole pending event so a full queue can never swallow a
/// key/button release. Returns the number of events stored (including
/// coalesced pointer updates). The device model consumes the queue at the
/// next `RUN` (`prepare_run_devices`).
pub fn display_input(
    world_id: u64,
    events: &[VmmDisplayInputEvent],
) -> Result<usize, VmError> {
    for event in events {
        validate_display_input(event)?;
    }
    let runtime = display_runtime(world_id)?;
    let mut runtime = runtime.lock();
    let mut stored = 0usize;
    for event in events {
        if event.kind == VMM_DISPLAY_INPUT_RELEASE_ALL {
            // Reserve priority for release: drop older queued state and keep
            // this event even when the bounded queue was full.
            runtime.display_input.clear();
            runtime.display_input.push(*event);
            stored += 1;
            continue;
        }
        if runtime.display_input.len() >= MAX_DISPLAY_INPUT_QUEUE {
            if event.kind == VMM_DISPLAY_INPUT_POINTER {
                if let Some(last) = runtime
                    .display_input
                    .iter_mut()
                    .rev()
                    .find(|queued| queued.kind == VMM_DISPLAY_INPUT_POINTER)
                {
                    *last = *event;
                    stored += 1;
                }
            }
            continue;
        }
        runtime.display_input.push(*event);
        stored += 1;
    }
    Ok(stored)
}

/// Drains the queued display input events of a world.
///
/// Returns `None` for an unknown world.
pub fn take_display_input(world_id: u64) -> Option<Vec<VmmDisplayInputEvent>> {
    let runtime = {
        let worlds = WORLDS.lock();
        Arc::clone(&worlds.get(&world_id)?.runtime)
    };
    let mut runtime = runtime.lock();
    Some(core::mem::take(&mut runtime.display_input))
}

/// Writes the guest boot-information page of a world at `gpa`.
///
/// The page describes the memory ranges reserved for the world and the virtual
/// devices of its machine (MMIO base, I/O APIC line, device-specific value).
/// `gpa` must be page aligned and mapped in the world.
pub fn write_boot_info(world_id: u64, gpa: u64) -> Result<(), VmError> {
    use crate::s9vm::{bootinfo, emulate};
    if gpa % PAGE_SIZE != 0 {
        return Err(VmError::Map(MapError::InvalidRange));
    }
    let mut worlds = WORLDS.lock();
    let world = worlds.get_mut(&world_id).ok_or(VmError::Unknown)?;
    if world.closing {
        return Err(VmError::Unknown);
    }
    if migration_blocks_mutations(world) || world.memory_busy || world.active_runs != 0 {
        return Err(VmError::Busy);
    }
    let memory = world
        .memory
        .as_ref()
        .ok_or(VmError::Map(MapError::NotMapped))?;
    let mut info = bootinfo::BootInfo::new();
    for region in memory.regions() {
        info.add_memory(region.gpa, region.len, bootinfo::memory_kind::RAM);
    }
    info.flags = bootinfo::flags::COMPLETE;
    let runtime = world.runtime.lock();
    let devices = runtime.machine.devices();
    if info.add_device(
        bootinfo::device_kind::CONSOLE,
        emulate::CONSOLE_IRQ_LINE as u32,
        emulate::CONSOLE_BASE,
        0,
    ) {
        info.flags |= bootinfo::flags::HAS_CONSOLE;
    }
    if info.add_device(
        bootinfo::device_kind::BLOCK,
        emulate::BLK_IRQ_LINE as u32,
        emulate::BLK_BASE,
        devices.blk.sectors(),
    ) {
        info.flags |= bootinfo::flags::HAS_BLOCK;
    }
    if info.add_device(
        bootinfo::device_kind::NETWORK,
        emulate::NET_IRQ_LINE as u32,
        emulate::NET_BASE,
        0,
    ) {
        info.flags |= bootinfo::flags::HAS_NETWORK;
    }
    let mut page = [0u8; bootinfo::SIZE];
    info.encode(&mut page);
    let hpa = memory
        .translate(gpa)
        .ok_or(VmError::Map(MapError::NotMapped))?;
    // SAFETY: `hpa` belongs to a frame reserved for this world and is mapped by
    // the HHDM; `SIZE` bytes stay inside the page.
    unsafe {
        core::ptr::copy_nonoverlapping(
            page.as_ptr(),
            crate::memory::phys_to_virt(hpa) as *mut u8,
            bootinfo::SIZE,
        );
    }
    Ok(())
}

/// Conventional guest-physical address of the firmware table image.
///
/// ACPI-compatible guests search for the `RSD PTR ` signature on 16-byte
/// boundaries in the extended BIOS data area and in the
/// `0x000E_0000..=0x000F_FFFF` window, so placing the image there makes it
/// discoverable without extending the boot-information page.
pub const ACPI_GPA: u64 = 0x000E_0000;

/// Writes the firmware description tables of a world at `base_gpa`.
///
/// The image is built from the world's vCPU APIC identifiers (one MADT Local
/// APIC entry each) and placed in guest memory. If the range is not mapped
/// yet, it is mapped read-only; if it already belongs to guest RAM (a firmware
/// region mapped by the loader, for instance), the tables are written into the
/// existing pages. `base_gpa` must be 16-byte aligned and the image must stay
/// inside the guest-physical address space.
pub fn write_acpi(world_id: u64, caps: &HwCaps, base_gpa: u64) -> Result<(), VmError> {
    use crate::s9vm::acpi::{AcpiBuilder, IMAGE_ALIGN, MAX_IMAGE_LEN};

    if base_gpa % IMAGE_ALIGN != 0 {
        return Err(VmError::Map(MapError::InvalidRange));
    }
    if base_gpa
        .checked_add(MAX_IMAGE_LEN as u64)
        .map_or(true, |end| end > MAX_GPA)
    {
        return Err(VmError::Map(MapError::InvalidRange));
    }

    // 1. APIC identifiers of the world's vCPUs (the MADT describes them).
    let apic_ids: Vec<u8> = {
        let worlds = WORLDS.lock();
        let world = worlds.get(&world_id).ok_or(VmError::Unknown)?;
        if world.vcpus.is_empty() {
            return Err(VmError::Map(MapError::InvalidRange));
        }
        world.vcpus.iter().map(|slot| slot.apic_id as u8).collect()
    };

    // 2. Builds the image outside the registry lock.
    let builder = AcpiBuilder::new(base_gpa, &apic_ids);
    let layout = builder
        .layout()
        .map_err(|_| VmError::Map(MapError::InvalidRange))?;
    let (acpi_start, acpi_end) = layout
        .guest_range(base_gpa)
        .ok_or(VmError::Map(MapError::InvalidRange))?;
    let mut image = alloc::vec![0u8; layout.total_len];
    builder
        .encode(&mut image)
        .map_err(|_| VmError::Map(MapError::InvalidRange))?;
    let len = image.len();
    let page_len = ((len as u64 + PAGE_SIZE - 1) / PAGE_SIZE) * PAGE_SIZE;

    // 3. Map (if needed) and copy in one memory transaction. A partial overlap
    //    is rejected instead of being mistaken for an already-backed window.
    with_world_memory(world_id, caps, |memory| {
        let mapped_here = !memory.range_mapped(base_gpa, page_len);
        if mapped_here {
            if let Err(error) = memory.map(caps, base_gpa, page_len, 1, 0) {
                return Err(error);
            }
        }
        let mut copied = 0usize;
        while copied < len {
            let page_gpa = base_gpa + ((copied / PAGE_SIZE as usize) * PAGE_SIZE as usize) as u64;
            let page_offset = copied % PAGE_SIZE as usize;
            let count = core::cmp::min(PAGE_SIZE as usize - page_offset, len - copied);
            let Some(hpa) = memory.translate(page_gpa) else {
                if mapped_here {
                    let _ = memory.unmap_mapping(base_gpa);
                }
                return Err(VmError::Map(MapError::NotMapped));
            };
            // SAFETY: the page belongs to this world and is mapped by the HHDM;
            // `page_offset + count <= PAGE_SIZE`.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    image[copied..].as_ptr(),
                    (crate::memory::phys_to_virt(hpa) as *mut u8).add(page_offset),
                    count,
                );
            }
            copied += count;
        }
        Ok(())
    })?;

    // 4. Publish the exact encoded range only after the copy succeeded.
    {
        let mut worlds = WORLDS.lock();
        let world = worlds.get_mut(&world_id).ok_or(VmError::Unknown)?;
        if world.closing {
            return Err(VmError::Unknown);
        }
        world.acpi_base = acpi_start;
        world.acpi_len = acpi_end.saturating_sub(acpi_start);
    }

    log::info!(
        "[s9vm] firmware tables at {:#x}: {} byte(s), {} vCPU(s)",
        base_gpa,
        len,
        apic_ids.len()
    );
    Ok(())
}

/// Peeks at the oldest pending exit event of a world, without consuming it.
///
/// The exit queue is owned by the policy; this accessor only feeds diagnostics
/// (`/dev/vmm/<id>/exits`) and never changes the queue.
pub fn peek_exit(world_id: u64) -> Result<VmmExitEvent, ()> {
    let runtime = {
        let worlds = WORLDS.lock();
        Arc::clone(&worlds.get(&world_id).ok_or(())?.runtime)
    };
    let exit = runtime.lock().exits.peek().map_err(|_| ());
    exit
}

/// Pops one frame transmitted by the guest and queued for the network
/// front-end. Returns `Ok(None)` when the queue is empty.
pub fn read_network_frame(world_id: u64) -> Result<Option<Vec<u8>>, ()> {
    let runtime = {
        let worlds = WORLDS.lock();
        Arc::clone(&worlds.get(&world_id).ok_or(())?.runtime)
    };
    let mut runtime = runtime.lock();
    if runtime.network_output.is_empty() {
        return Ok(None);
    }
    let frame = runtime.network_output.remove(0);
    runtime.network_output_bytes = runtime.network_output_bytes.saturating_sub(frame.len());
    Ok(Some(frame))
}

/// Capacity of the world's block device, in 512-byte sectors.
pub fn disk_sectors(world_id: u64) -> Option<u64> {
    let runtime = {
        let worlds = WORLDS.lock();
        Arc::clone(&worlds.get(&world_id)?.runtime)
    };
    let sectors = runtime.lock().machine.devices().blk.sectors();
    Some(sectors)
}

/// Reads sectors from the world's block device into `out`.
///
/// Returns the number of bytes copied, clamped to the disk capacity and to the
/// length of `out`.
pub fn read_disk(world_id: u64, sector: u64, out: &mut [u8]) -> Result<usize, ()> {
    let runtime = {
        let worlds = WORLDS.lock();
        Arc::clone(&worlds.get(&world_id).ok_or(())?.runtime)
    };
    let mut runtime = runtime.lock();
    let disk = runtime.machine.devices_mut().blk.disk_mut();
    let offset = sector
        .checked_mul(512)
        .and_then(|offset| usize::try_from(offset).ok())
        .ok_or(())?;
    if offset >= disk.len() {
        return Ok(0);
    }
    let count = core::cmp::min(out.len(), disk.len() - offset);
    out[..count].copy_from_slice(&disk[offset..offset + count]);
    Ok(count)
}

/// Writes sectors to the world's block device from `data`.
///
/// Returns the number of bytes written, clamped to the disk capacity and to
/// the length of `data`.
pub fn write_disk(world_id: u64, sector: u64, data: &[u8]) -> Result<usize, ()> {
    let runtime = {
        let worlds = WORLDS.lock();
        Arc::clone(&worlds.get(&world_id).ok_or(())?.runtime)
    };
    let mut runtime = runtime.lock();
    let disk = runtime.machine.devices_mut().blk.disk_mut();
    let offset = sector
        .checked_mul(512)
        .and_then(|offset| usize::try_from(offset).ok())
        .ok_or(())?;
    if offset >= disk.len() {
        return Ok(0);
    }
    let count = core::cmp::min(data.len(), disk.len() - offset);
    disk[offset..offset + count].copy_from_slice(&data[..count]);
    Ok(count)
}

/// Errors of [`load_disk`] and the chunked disk calls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiskError {
    /// The world does not exist (or is being destroyed).
    Unknown,
    /// Empty or non-sector-multiple image length.
    InvalidLength,
    /// Image larger than [`VMM_DISK_MAX_BYTES`] /
    /// [`VMM_DISK_MAX_CHUNKED_BYTES`].
    TooLarge,
    /// A chunk span falls outside the current disk capacity.
    OutOfBounds,
    /// The world is running (or owns a pending memory mutation).
    Busy,
    /// The backing disk allocation failed.
    OutOfMemory,
}

/// Replaces the contents of a world's block device with a disk image.
///
/// `bytes` must be a non-empty multiple of [`VMM_DISK_SECTOR_SIZE`] and at
/// most [`VMM_DISK_MAX_BYTES`]. The image is copied from sector 0, the device
/// is **never shrunk**, and the capacity after the call is at least
/// `max(current, VMM_DISK_DEFAULT_BYTES, image length)`. Bytes past the image
/// are zero, so a shorter image fully replaces the previous content; when the
/// device has to grow it is rebuilt zeroed (read-only mode preserved), which
/// resets its virtio transport state. Meant to be called before the guest
/// boots. Returns the resulting capacity in 512-byte sectors.
pub fn load_disk(world_id: u64, bytes: &[u8]) -> Result<u64, DiskError> {
    if bytes.is_empty() || bytes.len() as u64 % VMM_DISK_SECTOR_SIZE != 0 {
        return Err(DiskError::InvalidLength);
    }
    if bytes.len() as u64 > VMM_DISK_MAX_BYTES {
        return Err(DiskError::TooLarge);
    }
    let runtime = {
        let worlds = WORLDS.lock();
        let world = worlds.get(&world_id).ok_or(DiskError::Unknown)?;
        if world.closing || migration_blocks_mutations(world) {
            return Err(DiskError::Unknown);
        }
        Arc::clone(&world.runtime)
    };
    let mut runtime = runtime.lock();
    let blk = &mut runtime.machine.devices_mut().blk;
    let current = blk.sectors() * VMM_DISK_SECTOR_SIZE;
    // Grow-only: never shrink, and leave at least the documented default
    // capacity so a small image still yields a stable 256-sector device.
    let target = current.max(VMM_DISK_DEFAULT_BYTES).max(bytes.len() as u64);
    if target == current {
        // In-place replacement keeps the virtio transport state.
        let disk = blk.disk_mut();
        disk.fill(0);
        disk[..bytes.len()].copy_from_slice(bytes);
    } else {
        // Growth rebuilds the device zeroed; preserve the access mode.
        let read_only = blk.read_only();
        let mut fresh = if read_only {
            VirtioBlk::new_read_only(target as usize)
        } else {
            VirtioBlk::new(target as usize)
        };
        fresh.disk_mut()[..bytes.len()].copy_from_slice(bytes);
        *blk = fresh;
    }
    Ok(target / VMM_DISK_SECTOR_SIZE)
}

/// Resolves the runtime of a world that must be stopped for disk provisioning.
fn stopped_disk_runtime(world_id: u64) -> Result<Arc<SpinLock<WorldRuntime>>, DiskError> {
    let runtime = {
        let worlds = WORLDS.lock();
        let world = worlds.get(&world_id).ok_or(DiskError::Unknown)?;
        if world.closing {
            return Err(DiskError::Unknown);
        }
        if world.active_runs != 0 || world.memory_busy {
            return Err(DiskError::Busy);
        }
        Arc::clone(&world.runtime)
    };
    if runtime.lock().machine_checked_out {
        return Err(DiskError::Busy);
    }
    Ok(runtime)
}

/// Resets a world's block device to an empty zeroed disk of `total_bytes`.
///
/// `total_bytes` must be non-zero, a multiple of [`VMM_DISK_SECTOR_SIZE`]
/// and at most [`VMM_DISK_MAX_CHUNKED_BYTES`]. Used with
/// [`write_disk_range`] to provision disks larger than the single-call
/// [`load_disk`] bound (phase 4 graphical Linux). Refuses with
/// [`DiskError::Busy`] while the world runs. The allocation is fallible; on
/// any error the previous disk content is preserved. The read-only mode is
/// preserved and the virtio transport state is reset.
pub fn begin_disk(world_id: u64, total_bytes: u64) -> Result<(), DiskError> {
    if total_bytes == 0 || total_bytes % VMM_DISK_SECTOR_SIZE != 0 {
        return Err(DiskError::InvalidLength);
    }
    if total_bytes > VMM_DISK_MAX_CHUNKED_BYTES {
        return Err(DiskError::TooLarge);
    }
    let len = usize::try_from(total_bytes).map_err(|_| DiskError::TooLarge)?;
    let runtime = stopped_disk_runtime(world_id)?;
    let mut runtime = runtime.lock();
    if !runtime.machine.devices_mut().blk.resize_disk(len) {
        return Err(DiskError::OutOfMemory);
    }
    Ok(())
}

/// Writes `bytes` at byte `offset` of a world disk previously sized by
/// [`begin_disk`] (or [`load_disk`]).
///
/// `offset` must be sector-aligned and `offset + bytes.len()` must fit inside
/// the current disk; `bytes.len()` is bounded by [`VMM_DISK_MAX_BYTES`]. The
/// world must be stopped.
pub fn write_disk_range(world_id: u64, offset: u64, bytes: &[u8]) -> Result<(), DiskError> {
    if bytes.is_empty()
        || bytes.len() as u64 > VMM_DISK_MAX_BYTES
        || offset % VMM_DISK_SECTOR_SIZE != 0
    {
        return Err(DiskError::InvalidLength);
    }
    let end = offset
        .checked_add(bytes.len() as u64)
        .ok_or(DiskError::OutOfBounds)?;
    let runtime = stopped_disk_runtime(world_id)?;
    let mut runtime = runtime.lock();
    let disk_len = runtime.machine.devices().blk.disk().len() as u64;
    if end > disk_len {
        return Err(DiskError::OutOfBounds);
    }
    if !runtime
        .machine
        .devices_mut()
        .blk
        .write_disk_range(offset, bytes)
    {
        return Err(DiskError::OutOfBounds);
    }
    Ok(())
}

/// Diagnostic snapshot of one logical vCPU.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VcpuSnapshot {
    /// Opaque vCPU identifier.
    pub id: u64,
    /// Guest APIC identifier.
    pub apic_id: u32,
    /// `true` when a hardware context has been created (at least one `RUN`).
    pub hardware_ready: bool,
    /// `true` while a `RUN` request is pending or executing.
    pub executing: bool,
    /// `true` while the vCPU task is inside guest execution (VM entry/exits).
    pub in_guest: bool,
    /// Number of `RUN`s completed by this vCPU task.
    pub runs: u64,
    /// `true` when an NMI is pending delivery.
    pub pending_nmi: bool,
}

/// Diagnostic snapshot of every vCPU of a world.
pub fn vcpu_snapshots(world_id: u64) -> Option<Vec<VcpuSnapshot>> {
    let worlds = WORLDS.lock();
    let world = worlds.get(&world_id)?;
    Some(
        world
            .vcpus
            .iter()
            .map(|slot| VcpuSnapshot {
                id: slot.id,
                apic_id: slot.apic_id,
                hardware_ready: slot.hardware.is_some(),
                executing: slot.run_requested || slot.run_in_flight,
                in_guest: slot.in_guest,
                runs: slot.runs,
                pending_nmi: slot.pending_nmi,
            })
            .collect(),
    )
}

/// Writes the guest boot-parameter block at `gpa`.
///
/// The 1024-byte block (`s9vm::bootparams`) is the hand-off structure a real
/// operating-system guest expects: a physical memory map derived from the
/// world's mapped regions, the ACPI RSDP address, the console device and the
/// boot flags. `gpa` must be page aligned and already mapped in the world; the
/// block is copied through the HHDM like the boot-information page.
///
/// Region classification: write-back RAM that does not overlap a device window
/// is `USABLE`; anything mapped with a non-default memory type or overlapping
/// the console/block/network/APIC windows is `MMIO`; the firmware window
/// (the exact range published by [`write_acpi`]) is `ACPI_RECLAIMABLE`.
/// Adjacent ranges of the same kind are merged; capacity overflow is an error,
/// never a silently truncated successful hand-off.
pub fn write_boot_params(world_id: u64, gpa: u64) -> Result<(), VmError> {
    use crate::s9vm::{bootparams, emulate};

    if gpa % PAGE_SIZE != 0 {
        return Err(VmError::Map(MapError::InvalidRange));
    }
    let acpi_range = {
        let worlds = WORLDS.lock();
        let world = worlds.get(&world_id).ok_or(VmError::Unknown)?;
        (world.acpi_base != 0).then_some((
            world.acpi_base,
            world.acpi_base.saturating_add(world.acpi_len),
        ))
    };
    let device_windows = [
        (emulate::APIC_BASE, 0x1000),
        (emulate::IOAPIC_BASE, 0x1000),
        (emulate::CONSOLE_BASE, 0x1000),
        (emulate::BLK_BASE, 0x1000),
        (emulate::NET_BASE, 0x1000),
    ];
    let overrides = crate::s9vm::system::boot_override_windows(&device_windows, acpi_range)
        .map_err(map_boot_params_error)?;

    let mut worlds = WORLDS.lock();
    let world = worlds.get_mut(&world_id).ok_or(VmError::Unknown)?;
    if world.closing {
        return Err(VmError::Unknown);
    }
    if migration_blocks_mutations(world) || world.memory_busy || world.active_runs != 0 {
        return Err(VmError::Busy);
    }
    let memory = world
        .memory
        .as_ref()
        .ok_or(VmError::Map(MapError::NotMapped))?;

    let mut params = bootparams::BootParams::new();
    params.set_rsdp(world.acpi_base);
    params.set_console(emulate::CONSOLE_BASE, emulate::CONSOLE_IRQ_LINE as u32);
    params
        .set_flags(
            bootparams::flags::CONSOLE_PRESENT
                | bootparams::flags::BLOCK_PRESENT
                | bootparams::flags::NETWORK_PRESENT,
        )
        .map_err(|_| VmError::Map(MapError::InvalidRange))?;

    // Initrd/module ranges and the command line are authoritative in the
    // world registry: `SYS_VMM_LOAD_MODULE` and `SYS_VMM_SET_CMDLINE` fill
    // them before this block is written.
    for module in &world.modules {
        params
            .add_module(module.base, module.len)
            .map_err(|_| VmError::Map(MapError::InvalidRange))?;
    }
    params
        .set_cmdline(&world.cmdline[..world.cmdline_len])
        .map_err(|_| VmError::Map(MapError::InvalidRange))?;

    // Split only the intersections with device/ACPI windows. The boot-parameter
    // builder refuses overflow or capacity exhaustion; never truncate a map and
    // report success to the guest.
    let regions = memory.regions().map(|region| bootparams::MemoryEntry {
        base: region.gpa,
        len: region.len,
        kind: crate::s9vm::system::boot_region_kind(region.memtype),
    });
    params
        .set_memory_map(regions, &overrides)
        .map_err(map_boot_params_error)?;

    let mut page = [0u8; bootparams::SIZE];
    params.encode(&mut page);
    let hpa = memory
        .translate(gpa)
        .ok_or(VmError::Map(MapError::NotMapped))?;
    // SAFETY: `hpa` belongs to a frame reserved for this world, is mapped by
    // the HHDM, and `SIZE` bytes stay inside one 4 KiB page.
    unsafe {
        core::ptr::copy_nonoverlapping(
            page.as_ptr(),
            crate::memory::phys_to_virt(hpa) as *mut u8,
            bootparams::SIZE,
        );
    }
    // Read the device flags back from guest memory: a guest that reports a
    // device as "not advertised" can then be distinguished from a wrong
    // boot-parameter block on the writer side.
    let mut flags_readback = [0u8; 4];
    unsafe {
        core::ptr::copy_nonoverlapping(
            (crate::memory::phys_to_virt(hpa) as *const u8).add(bootparams::OFF_FLAGS),
            flags_readback.as_mut_ptr(),
            flags_readback.len(),
        );
    }
    let flags_readback = u32::from_le_bytes(flags_readback);
    drop(worlds);
    log::info!(
        "[s9vm] boot params at {:#x}: flags {:#x} (readback {:#x}), {} memory range(s), \
         {} module(s), cmdline {} byte(s), rsdp {:#x}",
        gpa,
        params.flags(),
        flags_readback,
        params.memory_count(),
        params.module_count(),
        params.cmdline_len(),
        params.rsdp_gpa()
    );
    Ok(())
}

fn map_boot_params_error(error: crate::s9vm::bootparams::BootParamsError) -> VmError {
    use crate::s9vm::bootparams::BootParamsError;
    match error {
        BootParamsError::TooManyMemoryEntries => VmError::Map(MapError::TooManyRegions),
        BootParamsError::TooManyModules => VmError::Map(MapError::TooManyRegions),
        BootParamsError::CmdlineTooLong => VmError::Map(MapError::InvalidRange),
        BootParamsError::MemoryMapOverlap => VmError::Map(MapError::Overlap),
        _ => VmError::Map(MapError::InvalidRange),
    }
}

/// Queues a frame for the network device of a world.
///
/// The frame is handed to the guest's receive queue at the next `RUN`; this is
/// the entry point a network scheme will use.
pub fn push_network_frame(world_id: u64, frame: &[u8]) -> Result<(), ()> {
    let runtime = {
        let worlds = WORLDS.lock();
        Arc::clone(&worlds.get(&world_id).ok_or(())?.runtime)
    };
    let mut runtime = runtime.lock();
    if frame.len() > MAX_FRAME_SIZE || runtime.pending_frames.len() >= MAX_PENDING_FRAMES {
        return Err(());
    }
    runtime.pending_frames.push(frame.to_vec());
    Ok(())
}

/// Queues an event in a world's queue.
pub fn push_exit(world_id: u64, event: VmmExitEvent) -> Result<(), ()> {
    let runtime = {
        let worlds = WORLDS.lock();
        Arc::clone(&worlds.get(&world_id).ok_or(())?.runtime)
    };
    let (result, waiters) = {
        let mut runtime = runtime.lock();
        let result = runtime.exits.push(event).map_err(|_| ());
        (result, Arc::clone(&runtime.exit_wait))
    };
    if result.is_ok() {
        waiters.wake_all();
    }
    result
}

/// Dequeues the next event of a world.
pub fn pop_exit(world_id: u64) -> Result<VmmExitEvent, ()> {
    let runtime = {
        let worlds = WORLDS.lock();
        Arc::clone(&worlds.get(&world_id).ok_or(())?.runtime)
    };
    let event = runtime.lock().exits.pop().map_err(|_| ());
    event
}

/// Cumulative execution counters of a world.
pub fn stats(world_id: u64) -> Option<WorldStats> {
    let runtime = {
        let worlds = WORLDS.lock();
        Arc::clone(&worlds.get(&world_id)?.runtime)
    };
    let stats = runtime.lock().stats;
    Some(stats)
}

/// Cumulative execution counters of every world.
pub fn total_stats() -> WorldStats {
    let worlds = WORLDS.lock();
    let mut total = WorldStats::default();
    for world in worlds.values() {
        total.add(&world.runtime.lock().stats);
    }
    total
}

/// Upper bound of the bucket that contains the `p`-th sample of the union of
/// every per-class histogram, in cycles.
///
/// The merged distribution is never materialised: the populations are summed
/// bucket by bucket across the classes, which keeps the accessor allocation
/// free. This is the same conservative semantics as
/// `ExitLatencyHistogram::percentile`.
fn merged_percentile(timing: &WorldTiming, p: u8, count: u64) -> u64 {
    if count == 0 {
        return 0;
    }
    let clamped = if p > 100 { 100 } else { p } as u64;
    let scaled = clamped.saturating_mul(count);
    let mut rank = scaled / 100;
    if scaled % 100 != 0 || rank == 0 {
        rank = rank.saturating_add(1);
    }
    let mut cumulative = 0u64;
    for bucket in 0..EXIT_LATENCY_BUCKETS {
        let mut population = 0u64;
        for index in 0..TIMING_CLASS_COUNT {
            if let Some(class) = WorldTiming::class_at(index) {
                population = population.saturating_add(timing.latency(class).bucket_count(bucket));
            }
        }
        cumulative = cumulative.saturating_add(population);
        if cumulative >= rank {
            return ExitLatencyHistogram::bucket_upper_bound(bucket);
        }
    }
    // Defensive: the populations sum to `count`, so the loop always returns.
    0
}

/// Builds a compact snapshot from the two per-world aggregates.
fn timing_snapshot(timing: &WorldTiming, handler: &ExitLatencyHistogram) -> WorldTimingSnapshot {
    let mut snapshot = WorldTimingSnapshot::default();
    let mut sum = 0u64;
    let mut min = u64::MAX;
    let mut max = 0u64;
    for index in 0..TIMING_CLASS_COUNT {
        let Some(class) = WorldTiming::class_at(index) else {
            continue;
        };
        let histogram = timing.latency(class);
        snapshot.per_class[index] = histogram.count();
        snapshot.exits = snapshot.exits.saturating_add(histogram.count());
        sum = sum.saturating_add(histogram.sum());
        if let Some(value) = histogram.min() {
            if value < min {
                min = value;
            }
        }
        if let Some(value) = histogram.max() {
            if value > max {
                max = value;
            }
        }
    }
    if snapshot.exits != 0 {
        snapshot.mean_cycles = sum / snapshot.exits;
        snapshot.min_cycles = min;
        snapshot.max_cycles = max;
        snapshot.p95_cycles = merged_percentile(timing, 95, snapshot.exits);
    }
    snapshot.handler_samples = handler.count();
    snapshot.handler_mean_cycles = handler.mean().unwrap_or(0);
    snapshot.handler_p95_cycles = handler.percentile(95).unwrap_or(0);
    snapshot.window = timing.total_rate().window();
    snapshot.peak_window = timing.total_rate().peak_window();
    snapshot
}

/// Read-only timing snapshot of a world.
///
/// Returns `None` when the world does not exist. Each vCPU accumulates samples
/// privately and merges them under the world-runtime lock when its RUN ends, so
/// a snapshot reports all completed slices without taking the registry lock
/// during guest execution.
pub fn timing(world_id: u64) -> Option<WorldTimingSnapshot> {
    let runtime = {
        let worlds = WORLDS.lock();
        Arc::clone(&worlds.get(&world_id)?.runtime)
    };
    let runtime = runtime.lock();
    Some(timing_snapshot(&runtime.timing, &runtime.handler_timing))
}

/// Returns the second-level translation pointer (EPTP) of a world.
///
/// The value is the pointer the control block uses to walk the guest physical
/// address space; it is the world's real translation table, not a mirror. It
/// stays valid as long as the world exists and its guest memory has not been
/// destroyed (the tables are freed by `destroy`), so the caller must not cache
/// it beyond the world's lifetime. The registry lock is taken briefly for the
/// lookup and never across guest execution.
///
/// Returns [`VmError::Unknown`] when the world does not exist, and
/// [`VmError::Map`] with [`MapError::NotMapped`] when the world has no guest
/// memory yet.
pub fn second_level_pointer(world_id: u64, caps: &HwCaps) -> Result<u64, VmError> {
    let worlds = WORLDS.lock();
    let world = worlds.get(&world_id).ok_or(VmError::Unknown)?;
    let memory = world
        .memory
        .as_ref()
        .ok_or(VmError::Map(MapError::NotMapped))?;
    Ok(memory.second_level_pointer(caps))
}

/// Number of pending events for a world.
pub fn exit_count(world_id: u64) -> Option<usize> {
    let runtime = {
        let worlds = WORLDS.lock();
        Arc::clone(&worlds.get(&world_id)?.runtime)
    };
    let count = runtime.lock().exits.len();
    Some(count)
}

// ============================================================================
// Device translation (IOMMU)
// ============================================================================

/// Validates the shape of an IOMMU map/unmap request.
fn validate_iommu_range(iova: u64, len: u64, require_2m: bool) -> Result<(), IommuError> {
    if len == 0
        || len > IOMMU_MAX_MAP_BYTES
        || len % IOMMU_PAGE_SIZE != 0
        || iova % IOMMU_PAGE_SIZE != 0
    {
        return Err(IommuError::InvalidRange);
    }
    if iova.checked_add(len).map_or(true, |end| end > MAX_GPA) {
        return Err(IommuError::InvalidRange);
    }
    if require_2m && (iova % IOMMU_LARGE_PAGE_SIZE != 0 || len % IOMMU_LARGE_PAGE_SIZE != 0) {
        return Err(IommuError::InvalidRange);
    }
    Ok(())
}

// ----------------------------------------------------------------------------
// Host VT-d mirroring (fail-closed)
// ----------------------------------------------------------------------------

/// One host-side mirror segment collected while the registry lock is held.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct HostIommuSegment {
    iova: u64,
    phys: u64,
    len: u64,
    kind: MappingKind,
    perms: MmuPerms,
}

impl HostIommuSegment {
    const fn end(self) -> u64 {
        self.iova.saturating_add(self.len)
    }
}

struct HostIommuDomainState {
    domain: Arc<HardwareIommuDomain>,
    generation: u64,
}

/// Serializes process-context map/unmap/destroy and makes generation checks meaningful.
///
/// This remains a spinlock internally; callers must acquire it with
/// [`crate::sync::lock_mutex`] so contention sleeps instead of starving the
/// holder and vCPU tasks.
static IOMMU_OP_LOCK: spin::Mutex<()> = spin::Mutex::new(());
/// Global BDF -> world reservation prevents two worlds owning one PCI function.
static IOMMU_DEVICE_WORLDS: SpinLock<BTreeMap<u32, u64>> = SpinLock::new(BTreeMap::new());
/// Host VT-d domains, one per `(world, PCI function)`.
static IOMMU_HOST_DOMAINS: SpinLock<BTreeMap<(u64, u32), HostIommuDomainState>> =
    SpinLock::new(BTreeMap::new());

fn iommu_host_ready() -> bool {
    crate::arch::iommu::backend().is_ready()
}

fn iommu_dma_prot(perms: MmuPerms) -> DmaProt {
    let mut bits = 0u8;
    if perms.read {
        bits |= DmaProt::READ.bits();
    }
    if perms.write {
        bits |= DmaProt::WRITE.bits();
    }
    DmaProt::from_bits(bits).unwrap_or(DmaProt::NONE)
}

fn map_host_iommu_error(error: crate::hardware::iommu::IommuError) -> IommuError {
    use crate::hardware::iommu::IommuError as HostError;
    match error {
        HostError::InvalidRange => IommuError::InvalidRange,
        HostError::Overlap | HostError::AlreadyMapped => IommuError::Overlap,
        HostError::NotMapped => IommuError::NotMapped,
        HostError::NoDomainSpace | HostError::Quiesced => IommuError::QuotaExceeded,
        HostError::NotPresent | HostError::BackendNotReady => IommuError::UnknownDomain,
        _ => IommuError::UnknownDomain,
    }
}

/// Returns (creating it on first use) the host VT-d domain of one PCI function.
fn host_iommu_domain(
    world_id: u64,
    sbdf: Sbdf,
    generation: u64,
) -> Result<(Arc<HardwareIommuDomain>, bool), crate::hardware::iommu::IommuError> {
    let key = (world_id, sbdf.to_u32());
    {
        let mut domains = IOMMU_HOST_DOMAINS.lock();
        if let Some(state) = domains.get_mut(&key) {
            state.generation = generation;
            return Ok((Arc::clone(&state.domain), false));
        }
    }
    let domain = crate::hardware::iommu::domain_for_owned(sbdf, None, FaultPolicy::Log)?;
    let mut map = IOMMU_HOST_DOMAINS.lock();
    if let Some(existing) = map.get(&key) {
        let existing = Arc::clone(&existing.domain);
        drop(map);
        let _ = crate::hardware::iommu::release_domain(&domain);
        return Ok((existing, false));
    }
    map.insert(
        key,
        HostIommuDomainState {
            domain: Arc::clone(&domain),
            generation,
        },
    );
    Ok((domain, true))
}

fn release_host_iommu_domain_entry(world_id: u64, device: u32, domain: &Arc<HardwareIommuDomain>) {
    let key = (world_id, device);
    let removed = {
        let mut domains = IOMMU_HOST_DOMAINS.lock();
        match domains.get(&key) {
            Some(state) if Arc::ptr_eq(&state.domain, domain) => {
                domains.remove(&key);
                true
            }
            _ => false,
        }
    };
    if removed {
        let _ = crate::hardware::iommu::release_domain(domain);
    }
}

/// Clears an in-flight IOMMU operation and rolls back unpublished ownership.
struct IommuBusyGuard {
    world_id: u64,
    device: u32,
    active: bool,
    reservation_owned: bool,
    logical_domain: Option<DomainId>,
    host_domains: Vec<(u32, Arc<HardwareIommuDomain>)>,
}

impl IommuBusyGuard {
    fn new(world_id: u64, device: u32) -> Self {
        Self {
            world_id,
            device,
            active: false,
            reservation_owned: false,
            logical_domain: None,
            host_domains: Vec::new(),
        }
    }

    fn arm(&mut self) {
        self.active = true;
    }

    fn commit(&mut self) {
        self.reservation_owned = false;
        self.logical_domain = None;
        self.host_domains.clear();
    }
}

impl Drop for IommuBusyGuard {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        if let Some(domain) = self.logical_domain.take() {
            let mut worlds = WORLDS.lock();
            if let Some(world) = worlds.get_mut(&self.world_id) {
                let _ = world.iommu.unbind_device(DeviceId(self.device));
                let _ = world.iommu.destroy_domain(domain);
            }
        }
        if self.reservation_owned {
            release_iommu_reservation(self.world_id, self.device);
        }
        for (device, domain) in self.host_domains.drain(..) {
            release_host_iommu_domain_entry(self.world_id, device, &domain);
        }
        let mut worlds = WORLDS.lock();
        let wakes = if let Some(world) = worlds.get_mut(&self.world_id) {
            world.iommu_busy = false;
            world.memory_busy = false;
            vcpu_run_waiters(world)
        } else {
            Vec::new()
        };
        drop(worlds);
        wake_waiters(wakes);
    }
}

fn rollback_host_map(domain: &HardwareIommuDomain, segments: &[HostIommuSegment]) {
    for segment in segments.iter().rev() {
        if mirror_host_unmap(domain, segment).is_err() {
            let _ = crate::hardware::iommu::teardown(domain.id());
            break;
        }
    }
}

fn rollback_host_unmap(
    host_domains: &[Arc<HardwareIommuDomain>],
    undone: &[(usize, HostIommuSegment)],
) {
    for &(index, segment) in undone.iter().rev() {
        if mirror_host_remap(&host_domains[index], &segment).is_err() {
            let _ = crate::hardware::iommu::teardown(host_domains[index].id());
        }
    }
}

/// Mirrors a model batch transactionally and propagates every failure.
fn mirror_host_map(
    domain: &HardwareIommuDomain,
    segments: &[HostIommuSegment],
) -> Result<(), crate::hardware::iommu::IommuError> {
    let mut installed = 0usize;
    for segment in segments {
        let prot = iommu_dma_prot(segment.perms);
        if let Err(error) =
            domain.map_kind(segment.iova, segment.phys, segment.len, prot, segment.kind)
        {
            for previous in segments[..installed].iter().rev() {
                if domain.unmap(previous.iova, previous.len).is_err() {
                    let _ = crate::hardware::iommu::teardown(domain.id());
                    break;
                }
            }
            return Err(error);
        }
        installed += 1;
    }
    crate::arch::iommu::backend().invalidate_domain(domain.id());
    Ok(())
}

fn mirror_host_unmap(
    domain: &HardwareIommuDomain,
    segment: &HostIommuSegment,
) -> Result<(), crate::hardware::iommu::IommuError> {
    domain.unmap(segment.iova, segment.len)?;
    crate::arch::iommu::backend().invalidate_domain(domain.id());
    Ok(())
}

fn mirror_host_remap(
    domain: &HardwareIommuDomain,
    segment: &HostIommuSegment,
) -> Result<(), crate::hardware::iommu::IommuError> {
    domain.map_kind(
        segment.iova,
        segment.phys,
        segment.len,
        iommu_dma_prot(segment.perms),
        segment.kind,
    )?;
    crate::arch::iommu::backend().invalidate_domain(domain.id());
    Ok(())
}

fn model_map_segment(
    model: &mut IommuModel,
    domain: DomainId,
    segment: &HostIommuSegment,
) -> Result<(), IommuError> {
    match segment.kind {
        MappingKind::Page2M => {
            model.map_2m(
                domain,
                segment.iova,
                segment.phys,
                segment.len,
                segment.perms,
            )?;
            Ok(())
        }
        MappingKind::Page4K => model
            .map(
                domain,
                segment.iova,
                segment.phys,
                segment.len,
                segment.perms,
            )
            .map(|_| ()),
        MappingKind::Page1G => Err(IommuError::InvalidRange),
    }
}

fn model_unmap_segment(
    model: &mut IommuModel,
    domain: DomainId,
    segment: &HostIommuSegment,
) -> Result<u64, IommuError> {
    match segment.kind {
        MappingKind::Page2M => model.unmap_2m(domain, segment.iova, segment.len),
        MappingKind::Page4K => model.unmap(domain, segment.iova, segment.len),
        MappingKind::Page1G => Err(IommuError::InvalidRange),
    }
}

fn rollback_model_map(model: &mut IommuModel, domain: DomainId, segments: &[HostIommuSegment]) {
    for segment in segments.iter().rev() {
        let _ = model_unmap_segment(model, domain, segment);
    }
}

fn reserve_iommu_device(world_id: u64, device: u32) -> Result<bool, IommuError> {
    let mut reservations = IOMMU_DEVICE_WORLDS.lock();
    match reservations.get(&device) {
        Some(owner) if *owner != world_id => Err(IommuError::UnknownDomain),
        Some(_) => Ok(false),
        None => {
            reservations.insert(device, world_id);
            Ok(true)
        }
    }
}

fn release_iommu_reservation(world_id: u64, device: u32) {
    let mut reservations = IOMMU_DEVICE_WORLDS.lock();
    if reservations.get(&device) == Some(&world_id) {
        reservations.remove(&device);
    }
}

fn release_iommu_reservations(world_id: u64) {
    IOMMU_DEVICE_WORLDS
        .lock()
        .retain(|_, owner| *owner != world_id);
}

/// Enables or disables identity IOMMU passthrough for one device of a world.
///
/// The world must be stopped. Enabling refuses devices already bound to a
/// domain; disabling returns [`IommuError::NotMapped`] when the device is not
/// in passthrough mode.
pub fn iommu_set_passthrough(
    world_id: u64,
    device: u32,
    perms: MmuPerms,
    enable: bool,
) -> Result<(), IommuError> {
    let _ops = crate::sync::lock_mutex(&IOMMU_OP_LOCK);
    let mut worlds = WORLDS.lock();
    let world = worlds.get_mut(&world_id).ok_or(IommuError::UnknownDomain)?;
    if world.closing
        || world.memory_busy
        || world.iommu_busy
        || world.active_runs != 0
        || migration_blocks_mutations(world)
    {
        return Err(IommuError::NotMapped);
    }
    if enable {
        world.iommu.enable_passthrough(DeviceId(device), perms)?;
    } else if !world.iommu.disable_passthrough(DeviceId(device)) {
        return Err(IommuError::NotMapped);
    }
    world.iommu_generation = world.iommu_generation.saturating_add(1);
    Ok(())
}

/// Maps an IOVA range to the host frames backing this world's guest memory.
///
/// The software model and host mirror commit together. A missing backend, a
/// model error, a host map error or a failed invalidation path leaves neither
/// a new model leaf nor a new host mapping behind.
pub fn iommu_map(
    world_id: u64,
    iova: u64,
    len: u64,
    perms: MmuPerms,
    require_2m: bool,
    device: u32,
) -> Result<u64, IommuError> {
    validate_iommu_range(iova, len, require_2m)?;
    if !iommu_host_ready() {
        log::warn!(
            "[s9vm] iommu: map refused for world {}: host backend not ready",
            world_id
        );
        return Err(IommuError::UnknownDomain);
    }
    let pages = len / IOMMU_PAGE_SIZE;
    let entries = if require_2m {
        len / IOMMU_LARGE_PAGE_SIZE
    } else {
        pages
    };
    if entries > MAX_ENTRIES_PER_DOMAIN as u64 {
        return Err(IommuError::QuotaExceeded);
    }
    let _ops = crate::sync::lock_mutex(&IOMMU_OP_LOCK);
    let mut busy = IommuBusyGuard::new(world_id, device);
    let (segments, domain, generation, next_generation) = {
        let mut worlds = WORLDS.lock();
        let world = worlds.get_mut(&world_id).ok_or(IommuError::UnknownDomain)?;
        if world.closing
            || world.memory_busy
            || world.iommu_busy
            || world.active_runs != 0
            || migration_blocks_mutations(world)
        {
            return Err(IommuError::NotMapped);
        }
        let memory = world.memory.as_ref().ok_or(IommuError::NotMapped)?;

        world.iommu_busy = true;
        world.memory_busy = true;
        busy.arm();
        busy.reservation_owned = reserve_iommu_device(world_id, device)?;

        // Validate and collect every translation before touching the host.
        let mirror_capacity =
            core::cmp::min(pages, crate::s9vm::iommu::MAX_ENTRIES_PER_DOMAIN as u64) as usize;
        let mut segments: Vec<HostIommuSegment> = Vec::with_capacity(mirror_capacity);
        if require_2m {
            let block_pages = IOMMU_LARGE_PAGE_SIZE / IOMMU_PAGE_SIZE;
            for leaf in 0..len / IOMMU_LARGE_PAGE_SIZE {
                let base = iova + leaf * IOMMU_LARGE_PAGE_SIZE;
                let Some(hpa) = memory.translate(base) else {
                    return Err(IommuError::NotMapped);
                };
                if hpa % IOMMU_LARGE_PAGE_SIZE != 0 {
                    return Err(IommuError::InvalidRange);
                }
                for sub in 1..block_pages {
                    if memory.translate(base + sub * IOMMU_PAGE_SIZE)
                        != Some(hpa + sub * IOMMU_PAGE_SIZE)
                    {
                        return Err(IommuError::NotMapped);
                    }
                }
                segments.push(HostIommuSegment {
                    iova: base,
                    phys: hpa,
                    len: IOMMU_LARGE_PAGE_SIZE,
                    kind: MappingKind::Page2M,
                    perms,
                });
            }
        } else {
            for page in 0..pages {
                let gpa = iova + page * IOMMU_PAGE_SIZE;
                let Some(hpa) = memory.translate(gpa) else {
                    return Err(IommuError::NotMapped);
                };
                segments.push(HostIommuSegment {
                    iova: gpa,
                    phys: hpa,
                    len: IOMMU_PAGE_SIZE,
                    kind: MappingKind::Page4K,
                    perms,
                });
            }
        }

        let generation = world.iommu_generation;
        let next_generation = generation.saturating_add(1);
        let domain = match world.iommu_devices.get(&device) {
            Some(state) => state.domain,
            None => {
                let domain = world.iommu.create_domain()?;
                busy.logical_domain = Some(domain);
                world.iommu.bind_device(domain, DeviceId(device))?;
                domain
            }
        };
        (segments, domain, generation, next_generation)
    };

    let (host_domain, host_created) =
        host_iommu_domain(world_id, Sbdf::from_u32(device), next_generation)
            .map_err(map_host_iommu_error)?;
    if host_created {
        busy.host_domains.push((device, Arc::clone(&host_domain)));
    }
    if let Err(error) = mirror_host_map(&host_domain, &segments) {
        return Err(map_host_iommu_error(error));
    }

    let commit_result: Result<(), IommuError> = (|| {
        let mut worlds = WORLDS.lock();
        let world = worlds.get_mut(&world_id).ok_or(IommuError::UnknownDomain)?;
        if world.closing
            || !world.memory_busy
            || !world.iommu_busy
            || world.active_runs != 0
            || world.iommu_generation != generation
            || world.memory.is_none()
        {
            return Err(IommuError::NotMapped);
        }

        let mut installed = 0usize;
        for segment in &segments {
            if let Err(error) = model_map_segment(&mut world.iommu, domain, segment) {
                rollback_model_map(&mut world.iommu, domain, &segments[..installed]);
                return Err(error);
            }
            installed += 1;
        }

        let state = world
            .iommu_devices
            .entry(device)
            .or_insert_with(|| DeviceIommuState {
                domain,
                segments: BTreeMap::new(),
                generation: next_generation,
            });
        for segment in &segments {
            state.segments.insert(segment.iova, *segment);
        }
        state.generation = next_generation;
        world.iommu_generation = next_generation;
        Ok(())
    })();
    if let Err(error) = commit_result {
        rollback_host_map(&host_domain, &segments);
        return Err(error);
    }

    busy.commit();
    Ok(pages)
}

/// Removes an IOVA range and revokes every overlapping leaf in every device
/// domain of the world. Host mappings are removed first; any failure restores
/// the already-removed host leaves and keeps the software model unchanged.
pub fn iommu_unmap(
    world_id: u64,
    iova: u64,
    len: u64,
    require_2m: bool,
    device: u32,
) -> Result<u64, IommuError> {
    validate_iommu_range(iova, len, require_2m)?;
    if !iommu_host_ready() {
        return Err(IommuError::UnknownDomain);
    }
    let _ops = crate::sync::lock_mutex(&IOMMU_OP_LOCK);
    let mut busy = IommuBusyGuard::new(world_id, device);
    let (affected, generation) = {
        let mut worlds = WORLDS.lock();
        let world = worlds.get_mut(&world_id).ok_or(IommuError::UnknownDomain)?;
        if world.closing
            || world.memory_busy
            || world.iommu_busy
            || world.active_runs != 0
            || migration_blocks_mutations(world)
        {
            return Err(IommuError::NotMapped);
        }
        if IOMMU_DEVICE_WORLDS.lock().get(&device) != Some(&world_id) {
            return Err(IommuError::UnknownDomain);
        }

        world.iommu_busy = true;
        world.memory_busy = true;
        busy.arm();
        let end = iova.checked_add(len).ok_or(IommuError::InvalidRange)?;
        let mut affected: Vec<(u32, DomainId, Vec<HostIommuSegment>)> = Vec::new();
        for (&raw_device, state) in &world.iommu_devices {
            let segments: Vec<HostIommuSegment> = state
                .segments
                .values()
                .copied()
                .filter(|segment| segment.iova < end && iova < segment.end())
                .collect();
            if !segments.is_empty() {
                affected.push((raw_device, state.domain, segments));
            }
        }
        if affected.is_empty() {
            return Err(IommuError::NotMapped);
        }
        (affected, world.iommu_generation)
    };

    let mut host_domains = Vec::with_capacity(affected.len());
    for &(raw_device, _, _) in &affected {
        let (domain, created) = host_iommu_domain(world_id, Sbdf::from_u32(raw_device), generation)
            .map_err(map_host_iommu_error)?;
        if created {
            busy.host_domains.push((raw_device, Arc::clone(&domain)));
        }
        host_domains.push(domain);
    }

    let mut undone: Vec<(usize, HostIommuSegment)> = Vec::new();
    for (index, (_, _, segments)) in affected.iter().enumerate() {
        for segment in segments {
            if let Err(error) = mirror_host_unmap(&host_domains[index], segment) {
                rollback_host_unmap(&host_domains, &undone);
                return Err(map_host_iommu_error(error));
            }
            undone.push((index, *segment));
        }
    }

    let commit_result: Result<u64, IommuError> = (|| {
        let mut worlds = WORLDS.lock();
        let world = worlds.get_mut(&world_id).ok_or(IommuError::UnknownDomain)?;
        if world.closing
            || !world.memory_busy
            || !world.iommu_busy
            || world.active_runs != 0
            || world.iommu_generation != generation
        {
            return Err(IommuError::NotMapped);
        }

        for (raw_device, domain, segments) in &affected {
            let state = world
                .iommu_devices
                .get(raw_device)
                .ok_or(IommuError::UnknownDomain)?;
            if state.domain != *domain {
                return Err(IommuError::UnknownDomain);
            }
            for segment in segments {
                if state.segments.get(&segment.iova) != Some(segment) {
                    return Err(IommuError::NotMapped);
                }
            }
        }

        let restore_states = |world: &mut World, removed: &[(u32, Vec<HostIommuSegment>)]| {
            for (raw_device, segments) in removed {
                if let Some(state) = world.iommu_devices.get_mut(raw_device) {
                    for segment in segments {
                        state.segments.insert(segment.iova, *segment);
                    }
                }
            }
        };

        let mut removed_states: Vec<(u32, Vec<HostIommuSegment>)> =
            Vec::with_capacity(affected.len());
        for (raw_device, _, segments) in &affected {
            let removed: Result<Vec<HostIommuSegment>, IommuError> = (|| {
                let state = world
                    .iommu_devices
                    .get_mut(raw_device)
                    .ok_or(IommuError::UnknownDomain)?;
                let mut removed: Vec<HostIommuSegment> = Vec::with_capacity(segments.len());
                for segment in segments {
                    let Some(existing) = state.segments.remove(&segment.iova) else {
                        for previous in removed.iter().rev() {
                            state.segments.insert(previous.iova, *previous);
                        }
                        return Err(IommuError::NotMapped);
                    };
                    if existing != *segment {
                        state.segments.insert(segment.iova, existing);
                        for previous in removed.iter().rev() {
                            state.segments.insert(previous.iova, *previous);
                        }
                        return Err(IommuError::NotMapped);
                    }
                    removed.push(existing);
                }
                Ok(removed)
            })();
            match removed {
                Ok(removed) => removed_states.push((*raw_device, removed)),
                Err(error) => {
                    restore_states(world, &removed_states);
                    return Err(error);
                }
            }
        }

        let mut model_removed: Vec<(DomainId, HostIommuSegment)> = Vec::new();
        for (_, domain, segments) in &affected {
            for segment in segments {
                if let Err(error) = model_unmap_segment(&mut world.iommu, *domain, segment) {
                    for (previous_domain, previous) in model_removed.iter().rev() {
                        let _ = model_map_segment(&mut world.iommu, *previous_domain, previous);
                    }
                    restore_states(world, &removed_states);
                    return Err(error);
                }
                model_removed.push((*domain, *segment));
            }
        }

        let mut removed_pages = 0u64;
        for (raw_device, removed) in &removed_states {
            removed_pages = removed_pages.saturating_add(
                removed
                    .iter()
                    .map(|segment| segment.len / IOMMU_PAGE_SIZE)
                    .sum(),
            );
            if let Some(state) = world.iommu_devices.get_mut(raw_device) {
                if state.segments.is_empty() {
                    let _ = world.iommu.unbind_device(DeviceId(*raw_device));
                }
            }
        }
        world.iommu_generation = world.iommu_generation.saturating_add(1);
        Ok(removed_pages)
    })();
    let removed_pages = match commit_result {
        Ok(removed_pages) => removed_pages,
        Err(error) => {
            rollback_host_unmap(&host_domains, &undone);
            return Err(error);
        }
    };

    busy.commit();
    Ok(removed_pages)
}

/// Translates one device-visible address of a world (diagnostic only).
pub fn iommu_translate(world_id: u64, iova: u64) -> Option<u64> {
    let mut worlds = WORLDS.lock();
    let world = worlds.get_mut(&world_id)?;
    if world.closing {
        return None;
    }
    for &device in world.iommu_devices.keys() {
        if let Some(translation) = world.iommu.translate_device_entry(DeviceId(device), iova) {
            return Some(translation.hpa);
        }
    }
    None
}

/// Number of leaves installed across every device domain of a world.
pub fn iommu_mapped_entries(world_id: u64) -> Option<usize> {
    let worlds = WORLDS.lock();
    let world = worlds.get(&world_id)?;
    Some(
        world
            .iommu_devices
            .values()
            .filter_map(|state| world.iommu.mapped_entries(state.domain))
            .sum(),
    )
}

/// Releases every host VT-d domain owned by a world.
fn release_host_iommu_domains(world_id: u64) {
    let domains: Vec<Arc<HardwareIommuDomain>> = {
        let mut map = IOMMU_HOST_DOMAINS.lock();
        let keys: Vec<(u64, u32)> = map
            .keys()
            .filter(|(world, _)| *world == world_id)
            .copied()
            .collect();
        keys.into_iter()
            .filter_map(|key| map.remove(&key))
            .map(|state| state.domain)
            .collect()
    };
    for domain in domains {
        if !crate::hardware::iommu::release_domain(&domain) {
            log::warn!(
                "[s9vm] iommu: world {} host domain {} still referenced; forcing teardown",
                world_id,
                domain.id().raw()
            );
            let _ = crate::hardware::iommu::teardown(domain.id());
        }
    }
}

/// Next vCPU identifier (global, never 0).
static NEXT_VCPU: AtomicU64 = AtomicU64::new(1);

/// Creates a logical vCPU in a world and the kernel task that drives it.
pub fn create_vcpu(world_id: u64, apic_id: u32) -> Result<u64, VcpuRegistryError> {
    // 1. Registers the vCPU without holding the lock during task creation.
    let id = {
        let mut worlds = WORLDS.lock();
        let world = worlds
            .get_mut(&world_id)
            .ok_or(VcpuRegistryError::WorldUnknown)?;
        if world.closing {
            return Err(VcpuRegistryError::WorldUnknown);
        }
        if migration_blocks_mutations(world) {
            return Err(VcpuRegistryError::Busy);
        }
        if !crate::s9vm::smp::valid_apic_id(apic_id) {
            return Err(VcpuRegistryError::InvalidApicId);
        }
        if world.vcpus.len() >= MAX_VCPUS_PER_WORLD {
            return Err(VcpuRegistryError::Limit);
        }
        if world.vcpus.iter().any(|slot| slot.apic_id == apic_id) {
            return Err(VcpuRegistryError::DuplicateApicId);
        }
        let mut id = NEXT_VCPU.fetch_add(1, Ordering::AcqRel);
        while id == 0 {
            id = NEXT_VCPU.fetch_add(1, Ordering::AcqRel);
        }
        let mut slot = new_vcpu_slot(id, apic_id);
        slot.creating = true;
        world.insert_vcpu(slot);
        id
    };
    // 2. Creates the vCPU's kernel task (ADR-4 model).
    log::info!("[s9vm] create_vcpu {}: spawning the vCPU kernel task", id);
    let task = match kthread::spawn("s9vm-vcpu", move || vcpu_task_main(world_id, id)) {
        Ok(task) => task,
        Err(_) => {
            log::warn!("[s9vm] create_vcpu {}: kernel task spawn failed", id);
            let _ = remove_vcpu(id);
            return Err(VcpuRegistryError::Thread);
        }
    };
    log::info!(
        "[s9vm] create_vcpu {}: kernel task {} spawned",
        id,
        task.as_u64()
    );
    // 3. Publish the task even when teardown won the race: destroy waits for
    //    `creating`, then joins this task instead of leaking a live kernel task.
    let registered = {
        let mut worlds = WORLDS.lock();
        match locate_slot(&mut worlds, id) {
            Some((world, index)) => {
                let slot = &mut world.vcpus[index];
                slot.task = Some(task);
                slot.creating = false;
                !world.closing
            }
            None => false,
        }
    };
    if !registered {
        return Err(VcpuRegistryError::WorldUnknown);
    }
    log::info!("[s9vm] create_vcpu {}: registered", id);
    Ok(id)
}

/// Registers a logical vCPU **without** spawning a kernel task.
///
/// The slot exists in the registry (so `write_acpi` can describe it, its
/// register block can be read and `destroy` has nothing to join), but
/// `request_run` is refused: there is no task to wake. Callers that use it
/// drive the vCPU with a direct `Vcpu` loop, which keeps the in-kernel
/// selftests independent from the scheduler.
pub fn create_vcpu_detached(world_id: u64, apic_id: u32) -> Result<u64, VcpuRegistryError> {
    let mut worlds = WORLDS.lock();
    let world = worlds
        .get_mut(&world_id)
        .ok_or(VcpuRegistryError::WorldUnknown)?;
    if world.closing {
        return Err(VcpuRegistryError::WorldUnknown);
    }
    if migration_blocks_mutations(world) {
        return Err(VcpuRegistryError::Busy);
    }
    if !crate::s9vm::smp::valid_apic_id(apic_id) {
        return Err(VcpuRegistryError::InvalidApicId);
    }
    if world.vcpus.len() >= MAX_VCPUS_PER_WORLD {
        return Err(VcpuRegistryError::Limit);
    }
    if world.vcpus.iter().any(|slot| slot.apic_id == apic_id) {
        return Err(VcpuRegistryError::DuplicateApicId);
    }
    let mut id = NEXT_VCPU.fetch_add(1, Ordering::AcqRel);
    while id == 0 {
        id = NEXT_VCPU.fetch_add(1, Ordering::AcqRel);
    }
    world.insert_vcpu(new_vcpu_slot(id, apic_id));
    Ok(id)
}

/// Destroys a logical vCPU. Returns `false` if it is unknown.
///
/// The kernel task is stopped and joined before the entry is removed: the
/// hardware context (control block, host stack, EPT) is never freed during a
/// guest entry.
pub fn destroy_vcpu(vcpu_id: u64) -> bool {
    destroy_vcpu_inner(vcpu_id, None).is_ok()
}

/// Destroys a vCPU within one overall timeout budget.
///
/// `Ok(())` means the slot was removed. `Thread` means creation or task exit is
/// still in progress; the caller may retry without forfeiting cleanup.
pub fn destroy_vcpu_timeout(vcpu_id: u64, timeout_ns: u64) -> Result<(), VcpuRegistryError> {
    destroy_vcpu_inner(vcpu_id, Some(now_ns().saturating_add(timeout_ns)))
}

fn destroy_vcpu_inner(vcpu_id: u64, deadline: Option<u64>) -> Result<(), VcpuRegistryError> {
    let (run_wait, done_wait, exit_wait, has_task) = {
        let mut worlds = WORLDS.lock();
        let Some((world, index)) = locate_slot(&mut worlds, vcpu_id) else {
            return Err(VcpuRegistryError::Unknown);
        };
        if migration_blocks_mutations(world) {
            return Err(VcpuRegistryError::Busy);
        }
        let slot = &mut world.vcpus[index];
        if slot.creating {
            return Err(VcpuRegistryError::Thread);
        }
        slot.shutdown = true;
        slot.stop.store(true, Ordering::Release);
        let exit_wait = Arc::clone(&world.runtime.lock().exit_wait);
        (
            Arc::clone(&slot.run_wait),
            Arc::clone(&slot.done_wait),
            exit_wait,
            slot.task.is_some(),
        )
    };
    run_wait.wake_all();
    done_wait.wake_all();
    exit_wait.wake_all();
    if has_task {
        let exited = match deadline {
            Some(deadline) => wait_vcpu_exited_until(vcpu_id, deadline),
            None => {
                wait_vcpu_exited(vcpu_id);
                true
            }
        };
        if !exited {
            return Err(VcpuRegistryError::Thread);
        }
    }
    if remove_vcpu(vcpu_id) {
        Ok(())
    } else {
        Err(VcpuRegistryError::Unknown)
    }
}

/// Why the vCPU task is about to enter the guest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RunClaim {
    /// Autonomous AP run claimed from the STARTUP-driven state machine.
    Auto,
    /// Policy `RUN` request (existing protocol with `run_done`/`run_result`).
    Policy,
}

/// Result of one non-blocking scheduling check for a vCPU task.
enum PollClaim {
    Exit,
    Ready(RunClaim),
    NotReady { poll: bool },
}

/// Evaluates one vCPU's scheduling state under the registry lock.
fn poll_vcpu_run(vcpu_id: u64) -> PollClaim {
    let mut worlds = WORLDS.lock();
    let Some((world, index)) = locate_slot(&mut worlds, vcpu_id) else {
        return PollClaim::Exit;
    };
    let slot = &mut world.vcpus[index];
    if slot.shutdown {
        return PollClaim::Exit;
    }
    if world.paused {
        return PollClaim::NotReady { poll: false };
    }
    if world.memory_busy || world.iommu_busy || world.migration.blocks_run() {
        return PollClaim::NotReady { poll: false };
    }
    if slot.auto_sched.should_auto_run() {
        slot.run_requested = false;
        slot.auto_sched.begin_run();
        return PollClaim::Ready(RunClaim::Auto);
    }
    if slot.run_requested {
        slot.run_requested = false;
        return PollClaim::Ready(RunClaim::Policy);
    }
    if slot.auto_sched.pending_halt() {
        let pending = slot.pending_nmi || slot.apic.lock().pending_vector().is_some();
        if pending && slot.auto_sched.on_interrupt() {
            slot.auto_sched.begin_run();
            return PollClaim::Ready(RunClaim::Auto);
        }
        return PollClaim::NotReady { poll: true };
    }
    PollClaim::NotReady { poll: false }
}

/// Sleeps until the vCPU can run (autonomous AP or policy request) or must
/// exit. Autonomous halted APs use a short polling deadline so an interrupt
/// injected by a path without a vCPU wake-up is still observed.
fn vcpu_wait_next_run(vcpu_id: u64) -> Option<RunClaim> {
    loop {
        let run_wait = {
            let mut worlds = WORLDS.lock();
            let Some((world, index)) = locate_slot(&mut worlds, vcpu_id) else {
                return None;
            };
            Arc::clone(&world.vcpus[index].run_wait)
        };
        match poll_vcpu_run(vcpu_id) {
            PollClaim::Exit => return None,
            PollClaim::Ready(claim) => return Some(claim),
            PollClaim::NotReady { poll } => {
                if poll {
                    let deadline =
                        crate::process::scheduler::now_ns().saturating_add(1_000_000);
                    match run_wait.wait_until_deadline(Some(deadline), || match poll_vcpu_run(vcpu_id)
                    {
                        PollClaim::Exit => Some(None),
                        PollClaim::Ready(claim) => Some(Some(claim)),
                        PollClaim::NotReady { .. } => None,
                    }) {
                        Some(Some(claim)) => return Some(claim),
                        Some(None) => return None,
                        None => continue,
                    }
                } else {
                    match run_wait.wait_until(|| match poll_vcpu_run(vcpu_id) {
                        PollClaim::Exit => Some(None),
                        PollClaim::Ready(claim) => Some(Some(claim)),
                        PollClaim::NotReady { .. } => None,
                    }) {
                        Some(claim) => return Some(claim),
                        None => return None,
                    }
                }
            }
        }
    }
}

/// Body of a vCPU's kernel task: waits for `RUN` requests, runs the guest
/// until the next policy exit, publishes the event then waits again.
///
/// Autonomous APs (STARTUP accepted) skip the policy request path: their task
/// loops while [`AutoSched::should_auto_run`] is true, parks on absorbed HLT
/// exits and resumes when an interrupt/NMI wakes them, and waits for policy
/// completion after any other policy exit.
fn vcpu_task_main(world_id: u64, vcpu_id: u64) {
    let _ = world_id;
    'run: loop {
        let claim = match vcpu_wait_next_run(vcpu_id) {
            Some(claim) => claim,
            None => break 'run,
        };

        {
            let mut worlds = WORLDS.lock();
            if let Some((world, index)) = locate_slot(&mut worlds, vcpu_id) {
                world.vcpus[index].in_guest = true;
            }
        }
        let result = execute_one_run(vcpu_id);

        match claim {
            RunClaim::Policy => {
                let done_wait = {
                    let mut worlds = WORLDS.lock();
                    let Some((world, index)) = locate_slot(&mut worlds, vcpu_id) else {
                        return;
                    };
                    let slot = &mut world.vcpus[index];
                    slot.in_guest = false;
                    slot.runs = slot.runs.saturating_add(1);
                    slot.run_done = true;
                    slot.run_in_flight = false;
                    slot.run_result = Some(result);
                    Arc::clone(&slot.done_wait)
                };
                done_wait.wake_all();
            }
            RunClaim::Auto => {
                let mut worlds = WORLDS.lock();
                let Some((world, index)) = locate_slot(&mut worlds, vcpu_id) else {
                    return;
                };
                let slot = &mut world.vcpus[index];
                slot.in_guest = false;
                slot.runs = slot.runs.saturating_add(1);
                if result.is_err() {
                    let fatal =
                        !matches!(&result, Err(RunError::Paused) | Err(RunError::Busy));
                    slot.auto_sched.on_run_error(fatal);
                }
            }
        }
    }
    cleanup_vcpu(vcpu_id);
}

/// Parks a vCPU task while a memory/IOMMU/migration operation owns the world.
fn wait_vcpu_not_busy(vcpu_id: u64) {
    loop {
        let (busy, run_wait) = {
            let mut worlds = WORLDS.lock();
            let Some((world, index)) = locate_slot(&mut worlds, vcpu_id) else {
                return;
            };
            let busy = world.memory_busy
                || world.iommu_busy
                || world.migration.blocks_run()
                || world.runtime.lock().machine_checked_out;
            (busy, Arc::clone(&world.vcpus[index].run_wait))
        };
        if !busy {
            return;
        }
        run_wait.wait_until(|| {
            let mut worlds = WORLDS.lock();
            let Some((world, _)) = locate_slot(&mut worlds, vcpu_id) else {
                return Some(());
            };
            let busy = world.memory_busy
                || world.iommu_busy
                || world.migration.blocks_run()
                || world.runtime.lock().machine_checked_out;
            if busy {
                None
            } else {
                Some(())
            }
        });
    }
}

/// Executes a `RUN` until one policy exit, one time slice at a time.
fn execute_one_run(vcpu_id: u64) -> Result<(), RunError> {
    let mut resume = false;
    while execute_one_slice(vcpu_id, resume)? {
        resume = true;
        // Unpinned, interrupts on: other tasks and TLB shootdowns get the CPU.
        crate::process::scheduler::yield_task();
        wait_vcpu_not_busy(vcpu_id);
    }
    Ok(())
}

fn execute_one_slice(vcpu_id: u64, resume: bool) -> Result<bool, RunError> {
    if crate::s9vm::active_cpu_count() == 0 {
        return Err(RunError::HardwareNotReady);
    }
    let caps = crate::s9vm::detect().ok_or(RunError::HardwareNotReady)?;
    // Pin the task to this CPU for the whole RUN. The VMCS is loaded (VMPTRLD)
    // on one CPU and cleared (VMCLEAR) at the end of the RUN on that same CPU.
    // The STI window opened by `service_pending_host_interrupts` lets the
    // timer interrupt run; without this guard it could preempt and migrate the
    // task, leaving the VMCS active on the old CPU and skipping the final
    // VMCLEAR there. The guard also makes the per-CPU activation check below
    // race-free. Interrupts stay masked outside the STI window, so this does
    // not lengthen the time other tasks wait on this CPU.
    let _pin = crate::sync::preempt::PreemptGuard::new();
    // VT-x activation is **per CPU**: the vCPU kernel task can be scheduled on
    // a CPU that has never executed `VMXON` (activation at boot only enables
    // the boot CPU). Running a guest there would execute VMX instructions
    // without a VMXON root and fault the kernel, so the task activates the
    // current CPU first (the activation is idempotent and cheap once done).
    // `VMXON` expects interrupts disabled.
    let activated =
        crate::s9vm::activation_region(crate::arch::x86_64::percpu::current_cpu_index()).is_some();
    if !activated {
        let result = crate::sync::with_irqs_disabled(|_| crate::s9vm::activate_current_cpu());
        if result.is_err() {
            log::warn!(
                "[s9vm] vcpu task: cannot activate VT-x on cpu {}",
                crate::arch::x86_64::percpu::current_cpu_index()
            );
            return Err(RunError::HardwareNotReady);
        }
    }
    // Host interrupts stay disabled during the guest entry: guest time is
    // bounded by the next exit (P0). VMX preemption (timer) will come with the
    // full preemption model.
    crate::sync::with_irqs_disabled(|_| run_vcpu(vcpu_id, &caps, resume))
}

/// Unloads the hardware context and signals the vCPU task's exit.
fn cleanup_vcpu(vcpu_id: u64) {
    let hardware = {
        let mut worlds = WORLDS.lock();
        match locate_slot(&mut worlds, vcpu_id) {
            Some((world, index)) => {
                let hardware = world.vcpus[index].hardware.take();
                if let Some(hardware) = hardware.as_ref() {
                    world.vcpus[index].pending_cpu =
                        Some((hardware.msr_state(), hardware.fpu_state()));
                }
                hardware
            }
            None => None,
        }
    };
    if let Some(mut hardware) = hardware {
        if crate::s9vm::active_cpu_count() > 0 {
            // SAFETY: no guest is running on this vCPU anymore.
            unsafe {
                let _ = hardware.clear();
            }
        }
    }
    let done_wait = {
        let mut worlds = WORLDS.lock();
        match locate_slot(&mut worlds, vcpu_id) {
            Some((world, index)) => {
                let slot = &mut world.vcpus[index];
                if !slot.run_done && (slot.run_requested || slot.run_in_flight) {
                    slot.run_done = true;
                    slot.run_in_flight = false;
                    slot.run_requested = false;
                    slot.run_result = Some(Err(RunError::UnknownVcpu));
                }
                slot.exited = true;
                Arc::clone(&slot.done_wait)
            }
            None => return,
        }
    };
    done_wait.wake_all();
}

/// Posts a `RUN` request without waiting for the vCPU task.
///
/// The request is marked in the slot, the vCPU kernel task is woken, and the
/// call returns immediately. The caller must collect completion with
/// [`wait_run_complete`] (or observe the exit queue). Only one `RUN` may be in
/// flight per vCPU; a second request before completion, or before an already
/// published result is consumed, returns [`RunError::Busy`].
///
/// This is the kernel-internal primitive used by the SMP selftest to queue two
/// vCPUs back-to-back and measure real overlap; it has no ABI/syscall surface.
pub fn request_run_async(vcpu_id: u64) -> Result<(), RunError> {
    let run_wait = {
        let mut worlds = WORLDS.lock();
        let Some((world, index)) = locate_slot(&mut worlds, vcpu_id) else {
            return Err(RunError::UnknownVcpu);
        };
        if world.closing {
            return Err(RunError::UnknownVcpu);
        }
        if world.paused {
            return Err(RunError::Paused);
        }
        if world.migration.blocks_run() {
            return Err(RunError::Busy);
        }
        let slot = &mut world.vcpus[index];
        if slot.shutdown || slot.task.is_none() {
            return Err(RunError::UnknownVcpu);
        }
        if !run_request_available(slot.run_in_flight, slot.run_requested, slot.run_done) {
            return Err(RunError::Busy);
        }
        slot.run_in_flight = true;
        slot.run_requested = true;
        Arc::clone(&slot.run_wait)
    };
    run_wait.wake_all();
    Ok(())
}

/// Waits, at most `timeout_ns`, for a previously posted `RUN` to complete.
///
/// Returns the result published by the vCPU task (`Ok` or a `RunError`), or
/// [`RunError::Timeout`] when the task did not finish within the budget. The
/// timed-out request stays in flight; the caller must not post another `RUN`
/// until it completes. Completion is single-consumer: after one waiter takes
/// the result, a second wait with no request in flight returns `UnknownVcpu`.
pub fn wait_run_complete(vcpu_id: u64, timeout_ns: u64) -> Result<(), RunError> {
    let deadline = now_ns().saturating_add(timeout_ns);
    loop {
        {
            let mut worlds = WORLDS.lock();
            match locate_slot(&mut worlds, vcpu_id) {
                Some((world, index)) => {
                    let slot = &mut world.vcpus[index];
                    if let Some(result) = take_run_result(&mut slot.run_done, &mut slot.run_result)
                    {
                        return result;
                    }
                    if !slot.run_in_flight && !slot.run_requested {
                        return Err(RunError::UnknownVcpu);
                    }
                }
                None => return Err(RunError::UnknownVcpu),
            }
        }
        if now_ns() >= deadline {
            return Err(RunError::Timeout);
        }
        sleep_current_task_ticks(1);
    }
}

/// Diagnostic state of the last `RUN` of a vCPU.
///
/// Returns `(done, in_flight, result)`. The result is `Some` as soon as the
/// vCPU task published the outcome of the run, so a caller that observes a
/// missing exit can distinguish "the run failed" from "the task never ran":
/// without it the only visible symptom is a timeout.
pub fn run_completion(vcpu_id: u64) -> Option<(bool, bool, Option<Result<(), RunError>>)> {
    let mut worlds = WORLDS.lock();
    let (world, index) = locate_slot(&mut worlds, vcpu_id)?;
    let slot = &world.vcpus[index];
    Some((slot.run_done, slot.run_in_flight, slot.run_result))
}

/// Requests execution of a vCPU and **blocks** the caller until the end of
/// that `RUN` (at most one policy exit).
///
/// Only one `RUN` can be in flight per vCPU; a second concurrent call receives
/// [`RunError::Busy`].
pub fn request_run(vcpu_id: u64) -> Result<(), RunError> {
    request_run_inner(vcpu_id, None)
}

/// Requests execution of a vCPU and waits at most `timeout_ns` for the end of
/// that `RUN`.
///
/// Returns [`RunError::Timeout`] if the vCPU task did not complete the request
/// within the budget. The request stays queued (`run_in_flight`), so a late
/// completion still clears the slot; the caller must treat the timeout as a
/// defect and must not issue another `RUN` before it completes.
pub fn request_run_timeout(vcpu_id: u64, timeout_ns: u64) -> Result<(), RunError> {
    request_run_async(vcpu_id)?;
    wait_run_complete(vcpu_id, timeout_ns)
}

fn request_run_inner(vcpu_id: u64, timeout_ns: Option<u64>) -> Result<(), RunError> {
    let (run_wait, done_wait) = {
        let mut worlds = WORLDS.lock();
        let Some((world, index)) = locate_slot(&mut worlds, vcpu_id) else {
            return Err(RunError::UnknownVcpu);
        };
        if world.closing {
            return Err(RunError::UnknownVcpu);
        }
        if world.paused {
            return Err(RunError::Paused);
        }
        if world.migration.blocks_run() {
            return Err(RunError::Busy);
        }
        let slot = &mut world.vcpus[index];
        if slot.shutdown || slot.task.is_none() {
            return Err(RunError::UnknownVcpu);
        }
        if !run_request_available(slot.run_in_flight, slot.run_requested, slot.run_done) {
            return Err(RunError::Busy);
        }
        slot.run_in_flight = true;
        slot.run_requested = true;
        (Arc::clone(&slot.run_wait), Arc::clone(&slot.done_wait))
    };
    run_wait.wake_one();

    if let Some(timeout_ns) = timeout_ns {
        let deadline = now_ns().saturating_add(timeout_ns);
        loop {
            {
                let mut worlds = WORLDS.lock();
                match locate_slot(&mut worlds, vcpu_id) {
                    Some((world, index)) => {
                        let slot = &mut world.vcpus[index];
                        if let Some(result) =
                            take_run_result(&mut slot.run_done, &mut slot.run_result)
                        {
                            return result;
                        }
                        if !slot.run_in_flight && !slot.run_requested {
                            return Err(RunError::UnknownVcpu);
                        }
                    }
                    None => return Err(RunError::UnknownVcpu),
                }
            }
            if now_ns() >= deadline {
                return Err(RunError::Timeout);
            }
            sleep_current_task_ticks(1);
        }
    }

    done_wait.wait_until(|| {
        let mut worlds = WORLDS.lock();
        match locate_slot(&mut worlds, vcpu_id) {
            Some((world, index)) => {
                let slot = &mut world.vcpus[index];
                if slot.run_done {
                    Some(
                        take_run_result(&mut slot.run_done, &mut slot.run_result)
                            .unwrap_or(Err(RunError::UnknownVcpu)),
                    )
                } else if !slot.run_in_flight && !slot.run_requested {
                    Some(Err(RunError::UnknownVcpu))
                } else {
                    None
                }
            }
            None => Some(Err(RunError::UnknownVcpu)),
        }
    })
}

/// Waits until at least one exit event is available in the vCPU's world, or
/// until the timeout expires.
///
/// `timeout_ns = 0` tests immediately (no wait). Returns `true` if an event is
/// pending, `false` on timeout.
pub fn wait_exit(vcpu_id: u64, timeout_ns: u64) -> Result<bool, VcpuRegistryError> {
    let (world_id, exit_wait) = {
        let mut worlds = WORLDS.lock();
        let Some((world, index)) = locate_slot(&mut worlds, vcpu_id) else {
            return Err(VcpuRegistryError::Unknown);
        };
        if world.closing || world.vcpus[index].shutdown {
            return Err(VcpuRegistryError::Unknown);
        }
        let exit_wait = Arc::clone(&world.runtime.lock().exit_wait);
        (world.record.id, exit_wait)
    };
    if exit_count(world_id).unwrap_or(0) > 0 {
        return Ok(true);
    }
    if timeout_ns == 0 {
        return Ok(false);
    }
    let deadline = crate::process::scheduler::now_ns().saturating_add(timeout_ns);
    let outcome = exit_wait.wait_until_deadline(Some(deadline), || {
        let worlds = WORLDS.lock();
        let Some(world) = worlds.get(&world_id) else {
            return Some(Err(VcpuRegistryError::Unknown));
        };
        if world.closing
            || world
                .vcpus
                .iter()
                .any(|slot| slot.id == vcpu_id && slot.shutdown)
        {
            return Some(Err(VcpuRegistryError::Unknown));
        }
        let runtime = Arc::clone(&world.runtime);
        drop(worlds);
        if runtime.lock().exits.len() > 0 {
            Some(Ok(true))
        } else {
            None
        }
    });
    outcome.unwrap_or(Ok(false))
}

/// Completes an exit that the policy emulated: writes the result value to
/// the guest `RAX` and adds `advance` bytes to the guest `RIP`.
///
/// `advance` is 0 for exits that already advanced `RIP` (I/O instructions);
/// it is the instruction length for exits that must be retried or skipped
/// after emulation (EPT violations, MMIO). Only the software register block is
/// updated: the next `RUN` rebuilds the guest state from it.
pub fn complete_exit(vcpu_id: u64, value: u64, advance: u64) -> Result<(), VcpuRegistryError> {
    let wake = {
        let mut worlds = WORLDS.lock();
        let world = vcpu_world_mut(&mut worlds, vcpu_id).ok_or(VcpuRegistryError::Unknown)?;
        if migration_blocks_mutations(world) {
            return Err(VcpuRegistryError::Busy);
        }
        let slot = world
            .vcpus
            .iter_mut()
            .find(|slot| slot.id == vcpu_id)
            .ok_or(VcpuRegistryError::Unknown)?;
        slot.regs.rax = match slot.pending_io.take() {
            Some((is_in, size)) => {
                crate::s9vm::guest::apply_io_completion(slot.regs.rax, value, size, is_in)
            }
            None => value,
        };
        slot.regs.rip = slot.regs.rip.wrapping_add(advance);
        if let Some(guest) = slot.guest.as_mut() {
            guest.rax = slot.regs.rax;
            guest.rip = slot.regs.rip;
        }
        if slot.auto_sched.complete_policy() {
            Some(Arc::clone(&slot.run_wait))
        } else {
            None
        }
    };
    if let Some(wake) = wake {
        wake.wake_all();
    }
    Ok(())
}

/// Schedules the injection of an external interrupt into a vCPU.
///
/// The injection is deferred: the vector is remembered and written into the
/// "VM-entry interruption information" field at the next `run_vcpu`. Returns
/// `Unknown` if the vCPU does not exist.
pub fn inject_irq(vcpu_id: u64, vector: u8) -> Result<(), VcpuRegistryError> {
    let wake = {
        let mut worlds = WORLDS.lock();
        let world = vcpu_world_mut(&mut worlds, vcpu_id).ok_or(VcpuRegistryError::Unknown)?;
        if migration_blocks_mutations(world) {
            return Err(VcpuRegistryError::Busy);
        }
        let slot = world
            .vcpus
            .iter_mut()
            .find(|slot| slot.id == vcpu_id)
            .ok_or(VcpuRegistryError::Unknown)?;
        // The local APIC is the single delivery path: the vector waits in the
        // IRR until the guest is interruptible (the execution loop injects it
        // and arms the interrupt window when needed).
        slot.apic.lock().inject(vector);
        if slot.auto_sched.on_interrupt() {
            Some(Arc::clone(&slot.run_wait))
        } else {
            None
        }
    };
    if let Some(wake) = wake {
        wake.wake_all();
    }
    Ok(())
}

/// Schedules the injection of an NMI into a vCPU (delivered at the next
/// `RUN`).
pub fn inject_nmi(vcpu_id: u64) -> Result<(), VcpuRegistryError> {
    let wake = {
        let mut worlds = WORLDS.lock();
        let world = vcpu_world_mut(&mut worlds, vcpu_id).ok_or(VcpuRegistryError::Unknown)?;
        if migration_blocks_mutations(world) {
            return Err(VcpuRegistryError::Busy);
        }
        let slot = world
            .vcpus
            .iter_mut()
            .find(|slot| slot.id == vcpu_id)
            .ok_or(VcpuRegistryError::Unknown)?;
        slot.pending_nmi = true;
        if slot.auto_sched.on_interrupt() {
            Some(Arc::clone(&slot.run_wait))
        } else {
            None
        }
    };
    if let Some(wake) = wake {
        wake.wake_all();
    }
    Ok(())
}

/// Posts `vector` to `vcpu_id` through the APICv posted-interrupt model.
///
/// Sets the target's PIR bit, runs the notification-vector handler and
/// forwards the resulting virtual-IRR vectors into the vCPU local APIC. Returns
/// the number of vectors moved (0 for an already-pending/rejected vector) or
/// `None` when the vCPU does not exist.
pub fn post_interrupt(vcpu_id: u64, vector: u8) -> Option<u32> {
    let (moved, wake) = {
        let mut worlds = WORLDS.lock();
        let world = vcpu_world_mut(&mut worlds, vcpu_id)?;
        if migration_blocks_mutations(world) {
            return Some(0);
        }
        let slot = world
            .vcpus
            .iter_mut()
            .find(|slot| slot.id == vcpu_id)?;
        let outcome = slot.apicv.post_interrupt(vector);
        if matches!(outcome, PostOutcome::Rejected) {
            return Some(0);
        }
        let notification = slot.apicv.posted.notification_vector;
        let moved = slot.apicv.handle_notification(notification);
        let bitmap = slot.apicv.drain_virtual_irr();
        {
            let mut apic = slot.apic.lock();
            for (word_index, mut bits) in bitmap.into_iter().enumerate() {
                while bits != 0 {
                    let bit = bits.trailing_zeros() as u8;
                    bits &= bits - 1;
                    apic.inject((word_index as u8) * 32 + bit);
                }
            }
        }
        let wake = if moved > 0 && slot.auto_sched.on_interrupt() {
            Some(Arc::clone(&slot.run_wait))
        } else {
            None
        };
        (moved, wake)
    };
    if let Some(wake) = wake {
        wake.wake_all();
    }
    Some(moved)
}

/// Sets the guest TSC offset applied by hardware on the next `RUN`.
pub fn set_vcpu_tsc_offset(vcpu_id: u64, offset: u64) -> bool {
    let mut worlds = WORLDS.lock();
    let Some(world) = vcpu_world_mut(&mut worlds, vcpu_id) else {
        return false;
    };
    if migration_blocks_mutations(world) {
        return false;
    }
    let Some(slot) = world.vcpus.iter_mut().find(|slot| slot.id == vcpu_id) else {
        return false;
    };
    slot.tsc_offset = offset;
    if let Some(hardware) = slot.hardware.as_mut() {
        hardware.set_tsc_offset(offset);
    }
    true
}

/// Enables or disables opt-in hardware APICv for a vCPU.
///
/// Returns `None` for an unknown vCPU, `Some(false)` when hardware APICv is
/// not supported/allowed by the detected VT-x capabilities, and `Some(true)`
/// when the request is recorded (applied at the next `RUN` configuration).
pub fn set_apicv_hw(vcpu_id: u64, enabled: bool) -> Option<bool> {
    if enabled {
        let caps = crate::s9vm::detect()?;
        if crate::s9vm::apicv_vmx::plan(
            caps.apic_register_virt,
            caps.virtual_interrupt_delivery,
            caps.posted_interrupts,
            caps.secondary_proc_allowed.may_be_one,
            caps.pin_allowed.may_be_one,
        )
        .is_none()
        {
            return Some(false);
        }
    }
    let mut worlds = WORLDS.lock();
    let world = vcpu_world_mut(&mut worlds, vcpu_id)?;
    let slot = world
        .vcpus
        .iter_mut()
        .find(|slot| slot.id == vcpu_id)?;
    slot.apicv_hw = enabled;
    Some(true)
}

/// Autonomous AP scheduler diagnostics:
/// `(auto_runs, suppressed_halts, wakeups, policy_waits)`.
pub fn auto_sched_stats(vcpu_id: u64) -> Option<(u32, u32, u32, u32)> {
    let mut worlds = WORLDS.lock();
    let world = vcpu_world_mut(&mut worlds, vcpu_id)?;
    let slot = world
        .vcpus
        .iter()
        .find(|slot| slot.id == vcpu_id)?;
    Some((
        slot.auto_sched.auto_runs(),
        slot.auto_sched.suppressed_halts(),
        slot.auto_sched.wakeups(),
        slot.auto_sched.policy_waits(),
    ))
}

/// APICv diagnostics for a vCPU: `(flags, notification_vector, pending,
/// delivered)`.
pub fn apicv_info(vcpu_id: u64) -> Option<(u32, u32, u32, u32)> {
    let mut worlds = WORLDS.lock();
    let world = vcpu_world_mut(&mut worlds, vcpu_id)?;
    let slot = world
        .vcpus
        .iter()
        .find(|slot| slot.id == vcpu_id)?;
    // Model always supports virtual APIC, virtual interrupt delivery and
    // posted interrupts.
    Some((
        0x7,
        u32::from(slot.apicv.posted.notification_vector),
        slot.apicv.pending_count(),
        slot.apicv.delivered_vectors,
    ))
}

/// Pauses a world (`RUN` refused until resumed).
pub fn pause(world_id: u64) -> Result<(), VmError> {
    let mut worlds = WORLDS.lock();
    let world = worlds.get_mut(&world_id).ok_or(VmError::Unknown)?;
    if world.closing {
        return Err(VmError::Unknown);
    }
    world.paused = true;
    world.control.fetch_or(WORLD_PAUSED, Ordering::Release);
    world.record.state = strat9_abi::vmm::state::PAUSED;
    Ok(())
}

/// Resumes a paused world.
pub fn resume(world_id: u64) -> Result<(), VmError> {
    let wakes: Vec<Arc<WaitQueue>> = {
        let mut worlds = WORLDS.lock();
        let world = worlds.get_mut(&world_id).ok_or(VmError::Unknown)?;
        if world.closing {
            return Err(VmError::Unknown);
        }
        if world.migration.blocks_lifecycle() || world.migration.is_in_doubt() {
            return Err(VmError::Busy);
        }
        world.paused = false;
        world.control.fetch_and(!WORLD_PAUSED, Ordering::Release);
        world.record.state = strat9_abi::vmm::state::RUNNING;
        world
            .vcpus
            .iter()
            .map(|slot| Arc::clone(&slot.run_wait))
            .collect()
    };
    for wake in wakes {
        wake.wake_all();
    }
    Ok(())
}

/// True if the world is paused.
pub fn is_paused(world_id: u64) -> bool {
    WORLDS
        .lock()
        .get(&world_id)
        .map(|world| world.paused)
        .unwrap_or(false)
}

/// Pending deliverable interrupt vector for a vCPU, if any.
pub fn pending_irq(vcpu_id: u64) -> Option<u8> {
    let mut worlds = WORLDS.lock();
    let world = vcpu_world_mut(&mut worlds, vcpu_id)?;
    let slot = world.vcpus.iter().find(|slot| slot.id == vcpu_id)?;
    let pending = slot.apic.lock().pending_vector();
    pending
}

/// Finds the world owning a vCPU (excluding closing worlds).
fn vcpu_world_mut(worlds: &mut WorldMap, vcpu_id: u64) -> Option<&mut World> {
    worlds
        .values_mut()
        .find(|world| !world.closing && world.vcpus.iter().any(|slot| slot.id == vcpu_id))
        .map(Box::as_mut)
}

/// Writes a vCPU's register block.
///
/// Refused while a `RUN` is queued or in flight: the vCPU task would overwrite
/// the block with the hardware state when it finishes.
pub fn set_vcpu_regs(
    vcpu_id: u64,
    regs: &strat9_abi::vmm::VmmRegs,
) -> Result<(), VcpuRegistryError> {
    if regs.abi_version != strat9_abi::vmm::VMM_ABI_VERSION {
        return Err(VcpuRegistryError::BadAbiVersion);
    }
    let mut worlds = WORLDS.lock();
    let world = vcpu_world_mut(&mut worlds, vcpu_id).ok_or(VcpuRegistryError::Unknown)?;
    if migration_blocks_mutations(world) {
        return Err(VcpuRegistryError::Busy);
    }
    let slot = world
        .vcpus
        .iter_mut()
        .find(|slot| slot.id == vcpu_id)
        .ok_or(VcpuRegistryError::Unknown)?;
    if slot.run_in_flight || slot.run_requested {
        return Err(VcpuRegistryError::Thread);
    }
    slot.regs = *regs;
    slot.guest = None;
    slot.pending_cpu = None;
    Ok(())
}

/// Reads a vCPU's register block.
pub fn get_vcpu_regs(vcpu_id: u64) -> Option<strat9_abi::vmm::VmmRegs> {
    let worlds = WORLDS.lock();
    for world in worlds.values() {
        if let Some(slot) = world.vcpus.iter().find(|slot| slot.id == vcpu_id) {
            return Some(slot.regs);
        }
    }
    None
}

/// Number of logical vCPUs of a world.
pub fn vcpu_count(world_id: u64) -> Option<u32> {
    WORLDS
        .lock()
        .get(&world_id)
        .map(|world| world.vcpus.len() as u32)
}

/// Sets the guest CPU description (CPUID policy) of a world.
///
/// The policy belongs to the world, not to a vCPU: the device model and the
/// CPUID replay live in the world's `Machine`, so every vCPU of the world
/// observes the same CPU. Returns `false` when the world does not exist.
pub fn set_cpuid_policy(world_id: u64, policy: crate::s9vm::cpuid::CpuidPolicy) -> bool {
    let runtime = {
        let worlds = WORLDS.lock();
        match worlds.get(&world_id) {
            Some(world) if !world.closing && !migration_blocks_mutations(world) => {
                Arc::clone(&world.runtime)
            }
            _ => return false,
        }
    };
    runtime.lock().machine.set_cpuid_policy(policy);
    true
}

/// Current guest CPU description (CPUID policy) of a world.
pub fn cpuid_policy(world_id: u64) -> Option<crate::s9vm::cpuid::CpuidPolicy> {
    let runtime = {
        let worlds = WORLDS.lock();
        Arc::clone(&worlds.get(&world_id)?.runtime)
    };
    let policy = runtime.lock().machine.cpuid_policy();
    Some(policy)
}

/// Diagnostic detail for a world: mapped pages and translation of a GPA.
pub fn debug_translate(id: u64, gpa: u64) -> Option<u64> {
    let memory_ref = {
        let worlds = WORLDS.lock();
        let world = worlds.get(&id)?;
        // A reference cannot be handed out beyond the lock: the translation is
        // copied before it is released.
        world
            .memory
            .as_ref()
            .and_then(|memory| memory.translate(gpa))
    };
    memory_ref
}

/// Failure of [`export_snapshot`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotExportError {
    /// Unknown world identifier.
    Unknown,
    /// vCPUs are active, memory/IOMMU busy or the world is closing/migrating.
    NotStopped,
    /// World state is not encodable.
    InvalidState,
    /// Encoded snapshot (including device/disk state) exceeds the bounded size.
    TooLarge,
}

/// Failure of [`restore_snapshot`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotRestoreError {
    /// The blob failed decoding/validation.
    Decode(SnapshotError),
    /// Unknown world identifier.
    UnknownWorld,
    /// vCPUs are active, memory/IOMMU busy or the world is closing.
    NotStopped,
    /// The target world vCPUs, memory regions or device state do not match.
    LayoutMismatch,
}

/// Exports a complete snapshot of a stopped world.
///
/// The snapshot contains the world name, command line, every vCPU register
/// block, complete guest CPU state (including MSR shadows and guest FPU/XSAVE
/// state) and local APIC state, every mapped guest memory region, the device
/// model state blob and the guest-visible IOMMU model (never host physical
/// addresses).
pub fn export_snapshot(world_id: u64) -> Result<Vec<u8>, SnapshotExportError> {
    let worlds = WORLDS.lock();
    let world = worlds.get(&world_id).ok_or(SnapshotExportError::Unknown)?;
    if world.closing
        || world.active_runs != 0
        || world.memory_busy
        || world.iommu_busy
        || migration_blocks_mutations(world)
    {
        return Err(SnapshotExportError::NotStopped);
    }
    encode_world_snapshot(world)
}

/// Encodes a quiescent world without checking the migration phase.
fn encode_world_snapshot(world: &World) -> Result<Vec<u8>, SnapshotExportError> {
    let mut snapshot = WorldSnapshot::new();
    snapshot.name = world.record.name_slice().to_vec();
    snapshot.silo_id = world.record.silo_id;
    snapshot.cmdline = world.cmdline[..world.cmdline_len].to_vec();
    for slot in &world.vcpus {
        let apic = slot.apic.lock().snapshot();
        let guest_state = slot
            .guest
            .unwrap_or_else(|| GuestState::from_abi_regs(&slot.regs));
        let mut cpu = CpuStateSnapshot::from_guest(&guest_state);
        if let Some(hardware) = slot.hardware.as_ref() {
            cpu.set_extended(hardware.msr_state(), hardware.fpu_state());
        } else if let Some((msr, fpu)) = slot.pending_cpu.as_ref() {
            cpu.set_extended(*msr, fpu.clone());
        }
        snapshot.vcpus.push(SnapshotVcpu {
            id: slot.id,
            apic_id: slot.apic_id,
            regs: slot.regs,
            cpu,
            pending_nmi: slot.pending_nmi,
            smp_init_pending: slot.smp_init_pending,
            smp_startup_pending: slot.smp_startup_pending,
            apic,
            auto_sched: slot.auto_sched.snapshot(),
            apicv: slot.apicv.snapshot(),
            apicv_hw: slot.apicv_hw,
            tsc_offset: slot.tsc_offset,
        });
    }
    if let Some(memory) = world.memory.as_ref() {
        for region in memory.map.regions() {
            let len = usize::try_from(region.len)
                .map_err(|_| SnapshotExportError::InvalidState)?;
            if len > crate::s9vm::snapshot::MAX_REGION_BYTES {
                return Err(SnapshotExportError::TooLarge);
            }
            let mut data = Vec::with_capacity(len);
            let mut offset = 0usize;
            while offset < len {
                let gpa = region
                    .gpa
                    .checked_add(offset as u64)
                    .ok_or(SnapshotExportError::InvalidState)?;
                let hpa = memory
                    .translate(gpa)
                    .ok_or(SnapshotExportError::InvalidState)?;
                let count = core::cmp::min(crate::s9vm::mmu::PAGE_SIZE as usize, len - offset);
                // SAFETY: `hpa` belongs to a guest frame of this world and is
                // mapped through the HHDM; `count` stays inside that page.
                let source = unsafe {
                    core::slice::from_raw_parts(
                        crate::memory::phys_to_virt(hpa) as *const u8,
                        count,
                    )
                };
                data.extend_from_slice(source);
                offset += count;
            }
            snapshot.memory.push(MemoryRegion {
                gpa: region.gpa,
                data,
            });
        }
    }
    {
        let runtime = world.runtime.lock();
        snapshot.devices.push(DeviceState {
            id: crate::s9vm::emulate::DEVICE_STATE_ID,
            data: runtime.machine.devices().snapshot_state(),
        });
    }
    snapshot.iommu = world.iommu.snapshot();
    snapshot.encode().map_err(|error| match error {
        SnapshotError::LimitExceeded => SnapshotExportError::TooLarge,
        _ => SnapshotExportError::InvalidState,
    })
}

/// Restores a snapshot exported by [`export_snapshot`] into a stopped world.
///
/// The world must already have the same vCPU layout and mapped memory ranges
/// (migration target prepared with the same configuration); vCPU state, local
/// APIC state, guest memory bytes, command line, name and device state are
/// overwritten from the blob. Returns the number of restored vCPUs.
pub fn restore_snapshot(world_id: u64, bytes: &[u8]) -> Result<u32, SnapshotRestoreError> {
    let snapshot =
        WorldSnapshot::decode(bytes).map_err(SnapshotRestoreError::Decode)?;
    let mut worlds = WORLDS.lock();
    let world = worlds
        .get_mut(&world_id)
        .ok_or(SnapshotRestoreError::UnknownWorld)?;
    if migration_blocks_mutations(world) {
        return Err(SnapshotRestoreError::NotStopped);
    }
    restore_world_snapshot(world, &snapshot)
}

fn leaf_hpa(memory: Option<&WorldMemory>, gpa: u64, size: u64) -> Option<u64> {
    let memory = memory?;
    let hpa = memory.translate(gpa)?;
    if hpa % size != 0 {
        return None;
    }
    let mut offset = 0u64;
    while offset < size {
        let page_gpa = gpa.checked_add(offset)?;
        let page_hpa = hpa.checked_add(offset)?;
        if memory.translate(page_gpa) != Some(page_hpa) {
            return None;
        }
        offset += crate::s9vm::mmu::PAGE_SIZE as u64;
    }
    Some(hpa)
}

fn restore_world_snapshot(
    world: &mut World,
    snapshot: &WorldSnapshot,
) -> Result<u32, SnapshotRestoreError> {
    if world.closing
        || world.active_runs != 0
        || world.memory_busy
        || world.iommu_busy
    {
        return Err(SnapshotRestoreError::NotStopped);
    }
    // Validate every section before any mutation so a failed restore leaves
    // the world exactly as it was.
    let mut device_blob: Option<&[u8]> = None;
    for device in &snapshot.devices {
        if device.id != crate::s9vm::emulate::DEVICE_STATE_ID || device.data.is_empty() {
            return Err(SnapshotRestoreError::LayoutMismatch);
        }
        if device_blob.is_some() {
            return Err(SnapshotRestoreError::LayoutMismatch);
        }
        device_blob = Some(&device.data);
    }
    let Some(device_blob) = device_blob else {
        return Err(SnapshotRestoreError::LayoutMismatch);
    };
    let mut iommu_snapshot = snapshot.iommu.clone();
    for domain in &mut iommu_snapshot.domains {
        for entry in &mut domain.entries {
            entry.hpa = leaf_hpa(world.memory.as_ref(), entry.gpa, entry.size.bytes())
                .ok_or(SnapshotRestoreError::LayoutMismatch)?;
        }
    }
    let restored_iommu = IommuModel::from_snapshot(&iommu_snapshot)
        .map_err(|_| SnapshotRestoreError::LayoutMismatch)?;
    if world.vcpus.len() != snapshot.vcpus.len() {
        return Err(SnapshotRestoreError::LayoutMismatch);
    }
    let mut vcpu_indices = Vec::with_capacity(snapshot.vcpus.len());
    for snap_vcpu in &snapshot.vcpus {
        let Some(index) = world
            .vcpus
            .iter()
            .position(|slot| slot.apic_id == snap_vcpu.apic_id)
        else {
            return Err(SnapshotRestoreError::LayoutMismatch);
        };
        if vcpu_indices.contains(&index) {
            return Err(SnapshotRestoreError::LayoutMismatch);
        }
        vcpu_indices.push(index);
    }
    match world.memory.as_ref() {
        Some(memory) => {
            for region in &snapshot.memory {
                if region.data.is_empty()
                    || region.data.len() % crate::s9vm::mmu::PAGE_SIZE as usize != 0
                    || !memory.range_mapped(region.gpa, region.data.len() as u64)
                {
                    return Err(SnapshotRestoreError::LayoutMismatch);
                }
                for offset in (0..region.data.len()).step_by(PAGE_SIZE as usize) {
                    if memory.translate(region.gpa + offset as u64).is_none() {
                        return Err(SnapshotRestoreError::LayoutMismatch);
                    }
                }
            }
        }
        None => {
            if !snapshot.memory.is_empty() {
                return Err(SnapshotRestoreError::LayoutMismatch);
            }
        }
    }
    {
        let mut runtime = world.runtime.lock();
        if !runtime.machine.devices_mut().restore_state(device_blob) {
            return Err(SnapshotRestoreError::LayoutMismatch);
        }
    }
    // All remaining steps were validated above and cannot fail.
    for (snap_vcpu, index) in snapshot.vcpus.iter().zip(vcpu_indices) {
        let slot = &mut world.vcpus[index];
        slot.regs = snap_vcpu.regs;
        slot.guest = Some(snap_vcpu.cpu.to_guest());
        slot.hardware = None;
        slot.pending_cpu = Some((snap_vcpu.cpu.msr, snap_vcpu.cpu.fpu.clone()));
        slot.pending_nmi = snap_vcpu.pending_nmi;
        slot.smp_init_pending = snap_vcpu.smp_init_pending;
        slot.smp_startup_pending = snap_vcpu.smp_startup_pending;
        slot.apicv = Apicv::from_snapshot(&snap_vcpu.apicv);
        slot.auto_sched = AutoSched::from_snapshot(&snap_vcpu.auto_sched);
        slot.apicv_hw = snap_vcpu.apicv_hw;
        slot.tsc_offset = snap_vcpu.tsc_offset;
        *slot.apic.lock() = snap_vcpu.restore_apic();
    }
    if let Some(memory) = world.memory.as_mut() {
        for region in &snapshot.memory {
            let mut offset = 0usize;
            while offset < region.data.len() {
                let gpa = region.gpa + offset as u64;
                let hpa = memory.translate(gpa).expect("validated guest range");
                let count = core::cmp::min(
                    crate::s9vm::mmu::PAGE_SIZE as usize,
                    region.data.len() - offset,
                );
                // SAFETY: same invariant as in `export_snapshot`.
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        region.data.as_ptr().add(offset),
                        crate::memory::phys_to_virt(hpa) as *mut u8,
                        count,
                    );
                }
                offset += count;
            }
        }
    }
    world.iommu = restored_iommu;
    world.iommu_devices.clear();
    world.iommu_generation = world.iommu_generation.saturating_add(1);
    let name_len = snapshot.name.len().min(NAME_MAX);
    world.record.name = [0u8; NAME_MAX];
    world.record.name[..name_len].copy_from_slice(&snapshot.name[..name_len]);
    world.record.name_len = name_len as u8;
    let cmdline_len = snapshot.cmdline.len().min(CMDLINE_MAX);
    world.cmdline = [0u8; CMDLINE_MAX];
    world.cmdline[..cmdline_len].copy_from_slice(&snapshot.cmdline[..cmdline_len]);
    world.cmdline_len = cmdline_len;
    world.refresh_smp();
    Ok(snapshot.vcpus.len() as u32)
}

const _: () = assert!(VMM_MIGRATION_MAX_CHUNK == migrate::MAX_CHUNK as u64);

/// Cold migration control error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MigrationControlError {
    Unknown,
    Busy,
    InvalidArgument,
    InvalidState,
    Unsupported,
    Timeout,
    Restore,
}

fn find_migration_world(worlds: &mut WorldMap, session: u64) -> Option<&mut World> {
    if session == 0 {
        return None;
    }
    worlds
        .values_mut()
        .map(Box::as_mut)
        .find(|world| world.migration_session == session)
}

fn phase_code(phase: MigrationPhase) -> u32 {
    match phase {
        MigrationPhase::None => 0,
        MigrationPhase::Source(SourcePhase::Idle) => migration_phase::SOURCE_IDLE,
        MigrationPhase::Source(SourcePhase::Tracking) => migration_phase::SOURCE_TRACKING,
        MigrationPhase::Source(SourcePhase::Round) => migration_phase::SOURCE_ROUND,
        MigrationPhase::Source(SourcePhase::Frozen) => migration_phase::SOURCE_FROZEN,
        MigrationPhase::Source(SourcePhase::Sent) => migration_phase::SOURCE_SENT,
        MigrationPhase::Source(SourcePhase::InDoubt) => migration_phase::SOURCE_IN_DOUBT,
        MigrationPhase::Source(SourcePhase::Released) => migration_phase::SOURCE_RELEASED,
        MigrationPhase::Target(TargetPhase::Reserved) => migration_phase::TARGET_RESERVED,
        MigrationPhase::Target(TargetPhase::Receiving) => migration_phase::TARGET_RECEIVING,
        MigrationPhase::Target(TargetPhase::Validated) => migration_phase::TARGET_VALIDATED,
        MigrationPhase::Target(TargetPhase::Committed) => migration_phase::TARGET_COMMITTED,
        MigrationPhase::Target(TargetPhase::Runnable) => migration_phase::TARGET_RUNNABLE,
        MigrationPhase::Target(TargetPhase::Aborted) => migration_phase::TARGET_ABORTED,
    }
}

fn restore_paused_state(world: &mut World) {
    world.paused = world.paused_before_migration;
    world.record.state = world.state_before_migration;
    let control = world.control.load(Ordering::Acquire) & !(WORLD_PAUSED | WORLD_MIGRATING);
    let control = if world.paused {
        control | WORLD_PAUSED
    } else {
        control
    };
    world.control.store(control, Ordering::Release);
}

fn clear_migration_payload(world: &mut World) {
    world.migration_buffer.clear();
    world.migration_pins.clear();
    world.migration_prepared = false;
}

fn reset_source_session(world: &mut World) -> Vec<Arc<WaitQueue>> {
    world.migration = MigrationPhase::None;
    world.migration_session = 0;
    world.migration_buffer = Vec::new();
    world.migration_prepared = false;
    world.migration_pins.clear();
    world.migration_transferred = 0;
    world.migration_total_bytes = 0;
    world.migration_checksum = 0;
    restore_paused_state(world);
    vcpu_run_waiters(world)
}

/// Migration session bound to a world, if any.
pub fn migration_session_of(world_id: u64) -> Option<u64> {
    let worlds = WORLDS.lock();
    let session = worlds.get(&world_id)?.migration_session;
    (session != 0).then_some(session)
}

/// Opens a cold local migration session and returns its identifier.
pub fn migration_open(world_id: u64, direction: u32) -> Result<u64, MigrationControlError> {
    if direction != migration_direction::SOURCE && direction != migration_direction::TARGET {
        return Err(MigrationControlError::InvalidArgument);
    }
    let mut worlds = WORLDS.lock();
    let candidate = NEXT_MIGRATION_SESSION.fetch_add(1, Ordering::AcqRel);
    let session = migrate::next_session_id(candidate, |id| {
        worlds.values().any(|world| world.migration_session == id)
    });
    let world = worlds.get_mut(&world_id).ok_or(MigrationControlError::Unknown)?;
    if world.closing {
        return Err(MigrationControlError::Unknown);
    }
    if world.iommu.passthrough_count() > 0
        || world.iommu.device_count() > 0
        || !world.iommu_devices.is_empty()
    {
        return Err(MigrationControlError::Unsupported);
    }
    match world.migration {
        MigrationPhase::None | MigrationPhase::Target(TargetPhase::Aborted) => {}
        _ => return Err(MigrationControlError::Busy),
    }
    if world.memory_busy
        || world.iommu_busy
        || world.active_runs != 0
        || world
            .vcpus
            .iter()
            .any(|slot| slot.run_requested || slot.run_in_flight || slot.in_guest)
        || world.runtime.lock().machine_checked_out
    {
        return Err(MigrationControlError::Busy);
    }
    world.paused_before_migration = world.paused;
    world.state_before_migration = world.record.state;
    world.migration_session = session;
    world.migration = if direction == migration_direction::SOURCE {
        MigrationPhase::Source(
            SourcePhase::Idle
                .transition(SourcePhase::Tracking)
                .map_err(|_| MigrationControlError::InvalidState)?,
        )
    } else {
        MigrationPhase::Target(TargetPhase::Reserved)
    };
    world.migration_buffer.clear();
    world.migration_prepared = false;
    world.migration_pins.clear();
    world.migration_transferred = 0;
    world.migration_total_bytes = 0;
    world.migration_checksum = 0;
    world.control.fetch_or(WORLD_MIGRATING, Ordering::Release);
    let wakes = vcpu_run_waiters(world);
    drop(worlds);
    wake_waiters(wakes);
    Ok(session)
}

fn source_finish_abort(world: &mut World) -> Vec<Arc<WaitQueue>> {
    reset_source_session(world)
}

/// Executes a migration control command.
pub fn migration_ctl(
    session: u64,
    request: &VmmMigrationCtl,
) -> Result<(), MigrationControlError> {
    if request.abi_version != VMM_MIGRATION_VERSION
        || request.command == 0
        || request.command > 6
    {
        return Err(MigrationControlError::InvalidArgument);
    }
    match request.command {
        migration_ctl::FREEZE => migration_freeze(session),
        migration_ctl::VALIDATE => migration_validate(session),
        migration_ctl::COMMIT => migration_commit(session),
        migration_ctl::ACTIVATE => migration_activate(session),
        migration_ctl::ABORT => migration_abort(session),
        migration_ctl::RELEASE => migration_release(session),
        _ => Err(MigrationControlError::InvalidArgument),
    }
}

fn migration_freeze(session: u64) -> Result<(), MigrationControlError> {
    let (wakes, budget) = {
        let mut worlds = WORLDS.lock();
        let world = find_migration_world(&mut worlds, session)
            .ok_or(MigrationControlError::Unknown)?;
        if world.closing {
            return Err(MigrationControlError::Unknown);
        }
        let next = match world.migration {
            MigrationPhase::Source(phase) => phase
                .transition(SourcePhase::Frozen)
                .map_err(|_| MigrationControlError::InvalidState)?,
            _ => return Err(MigrationControlError::InvalidState),
        };
        world.migration = MigrationPhase::Source(next);
        world.paused = true;
        world.control.fetch_or(WORLD_PAUSED | WORLD_MIGRATING, Ordering::Release);
        world.record.state = strat9_abi::vmm::state::PAUSED;
        (vcpu_run_waiters(world), crate::process::scheduler::ticks())
    };
    wake_waiters(wakes);
    let budget_ticks = (1_000_000_000 / crate::arch::timer::NS_PER_TICK).max(1);
    let deadline = budget.saturating_add(budget_ticks);
    loop {
        let quiescent = {
            let worlds = WORLDS.lock();
            let Some(world) = worlds.values().find(|w| w.migration_session == session) else {
                return Err(MigrationControlError::Unknown);
            };
            !world.memory_busy
                && !world.iommu_busy
                && world.active_runs == 0
                && !world.runtime.lock().machine_checked_out
        };
        if quiescent {
            break;
        }
        if crate::process::scheduler::ticks() >= deadline {
            let mut worlds = WORLDS.lock();
            if let Some(world) = find_migration_world(&mut worlds, session) {
                let wakes = source_finish_abort(world);
                drop(worlds);
                wake_waiters(wakes);
            }
            return Err(MigrationControlError::Timeout);
        }
        sleep_current_task_ticks(1);
    }
    let mut worlds = WORLDS.lock();
    let world = find_migration_world(&mut worlds, session)
        .ok_or(MigrationControlError::Unknown)?;
    if world.migration != MigrationPhase::Source(SourcePhase::Frozen) {
        return Err(MigrationControlError::InvalidState);
    }
    let prepared = (|| -> Result<Vec<u8>, MigrationControlError> {
        world.migration_pins.clear();
        if let Some(memory) = world.memory.as_ref() {
            let regions: Vec<(u64, u64)> = memory
                .map
                .regions()
                .map(|region| (region.gpa, region.len))
                .collect();
            for (gpa, len) in regions {
                world
                    .migration_pins
                    .pin(gpa, len)
                    .map_err(|_| MigrationControlError::InvalidState)?;
            }
        }
        encode_world_snapshot(world).map_err(|error| match error {
            SnapshotExportError::TooLarge => MigrationControlError::InvalidArgument,
            _ => MigrationControlError::InvalidState,
        })
    })();
    let bytes = match prepared {
        Ok(bytes) => bytes,
        Err(error) => {
            let wakes = source_finish_abort(world);
            drop(worlds);
            wake_waiters(wakes);
            return Err(error);
        }
    };
    world.migration_checksum = crate::s9vm::snapshot::fnv1a(&bytes);
    world.migration_total_bytes = bytes.len() as u64;
    world.migration_transferred = 0;
    world.migration_buffer = bytes;
    world.migration_prepared = true;
    Ok(())
}

fn migration_validate(session: u64) -> Result<(), MigrationControlError> {
    let mut worlds = WORLDS.lock();
    let world = find_migration_world(&mut worlds, session)
        .ok_or(MigrationControlError::Unknown)?;
    let next = match world.migration {
        MigrationPhase::Target(TargetPhase::Receiving) => TargetPhase::Receiving
            .transition(TargetPhase::Validated)
            .map_err(|_| MigrationControlError::InvalidState)?,
        _ => return Err(MigrationControlError::InvalidState),
    };
    if world.migration_buffer.is_empty()
        || world.migration_buffer.len() as u64 > VMM_SNAPSHOT_MAX_BYTES
        || WorldSnapshot::decode(&world.migration_buffer).is_err()
    {
        world.migration = MigrationPhase::Target(
            TargetPhase::Receiving
                .abort()
                .map_err(|_| MigrationControlError::InvalidState)?,
        );
        clear_migration_payload(world);
        restore_paused_state(world);
        return Err(MigrationControlError::InvalidArgument);
    }
    world.migration = MigrationPhase::Target(next);
    Ok(())
}

fn migration_commit(session: u64) -> Result<(), MigrationControlError> {
    let mut wakes = Vec::new();
    {
        let mut worlds = WORLDS.lock();
        let world = find_migration_world(&mut worlds, session)
            .ok_or(MigrationControlError::Unknown)?;
        if matches!(world.migration, MigrationPhase::Source(SourcePhase::Sent)) {
            let next = SourcePhase::Sent
                .transition(SourcePhase::InDoubt)
                .map_err(|_| MigrationControlError::InvalidState)?;
            world.migration = MigrationPhase::Source(next);
            clear_migration_payload(world);
            world.paused = true;
            world.control.fetch_or(WORLD_PAUSED | WORLD_MIGRATING, Ordering::Release);
            world.record.state = strat9_abi::vmm::state::PAUSED;
            return Ok(());
        }
        if world.migration != MigrationPhase::Target(TargetPhase::Validated) {
            return Err(MigrationControlError::InvalidState);
        }
        let snapshot =
            WorldSnapshot::decode(&world.migration_buffer).map_err(|_| MigrationControlError::Restore)?;
        if restore_world_snapshot(world, &snapshot).is_err() {
            let aborted = TargetPhase::Validated
                .restore_failed()
                .map_err(|_| MigrationControlError::InvalidState)?;
            world.migration = MigrationPhase::Target(aborted);
            clear_migration_payload(world);
            restore_paused_state(world);
            return Err(MigrationControlError::Restore);
        }
        let committed = TargetPhase::Validated
            .transition(TargetPhase::Committed)
            .map_err(|_| MigrationControlError::InvalidState)?;
        world.migration = MigrationPhase::Target(committed);
        clear_migration_payload(world);
        wakes = vcpu_run_waiters(world);
    }
    wake_waiters(wakes);
    Ok(())
}

fn migration_activate(session: u64) -> Result<(), MigrationControlError> {
    let mut worlds = WORLDS.lock();
    let world = find_migration_world(&mut worlds, session)
        .ok_or(MigrationControlError::Unknown)?;
    let next = match world.migration {
        MigrationPhase::Target(TargetPhase::Committed) => TargetPhase::Committed
            .transition(TargetPhase::Runnable)
            .map_err(|_| MigrationControlError::InvalidState)?,
        _ => return Err(MigrationControlError::InvalidState),
    };
    world.migration = MigrationPhase::Target(next);
    clear_migration_payload(world);
    world.control.fetch_and(!WORLD_MIGRATING, Ordering::Release);
    let wakes = vcpu_run_waiters(world);
    drop(worlds);
    wake_waiters(wakes);
    Ok(())
}


fn migration_abort(session: u64) -> Result<(), MigrationControlError> {
    let wakes;
    {
        let mut worlds = WORLDS.lock();
        let world = find_migration_world(&mut worlds, session)
            .ok_or(MigrationControlError::Unknown)?;
        match world.migration {
            MigrationPhase::Source(phase) => match phase
                .abort()
                .map_err(|_| MigrationControlError::InvalidState)?
            {
                SourcePhase::Idle => wakes = source_finish_abort(world),
                next => {
                    world.migration = MigrationPhase::Source(next);
                    clear_migration_payload(world);
                    wakes = vcpu_run_waiters(world);
                }
            },
            MigrationPhase::Target(phase) => {
                let aborted = phase
                    .abort()
                    .map_err(|_| MigrationControlError::InvalidState)?;
                world.migration = MigrationPhase::Target(aborted);
                clear_migration_payload(world);
                restore_paused_state(world);
                wakes = vcpu_run_waiters(world);
            }
            MigrationPhase::None => return Err(MigrationControlError::InvalidState),
        }
    }
    wake_waiters(wakes);
    Ok(())
}

fn migration_release(session: u64) -> Result<(), MigrationControlError> {
    let wakes;
    {
        let mut worlds = WORLDS.lock();
        let world = find_migration_world(&mut worlds, session)
            .ok_or(MigrationControlError::Unknown)?;
        match world.migration {
            MigrationPhase::Source(phase) if phase == SourcePhase::InDoubt => {
                let released = phase
                    .release()
                    .map_err(|_| MigrationControlError::InvalidState)?;
                world.migration = MigrationPhase::Source(released);
                clear_migration_payload(world);
                world.control.fetch_and(!WORLD_MIGRATING, Ordering::Release);
                wakes = vcpu_run_waiters(world);
            }
            MigrationPhase::Target(TargetPhase::Runnable)
            | MigrationPhase::Target(TargetPhase::Aborted) => {
                world.migration = MigrationPhase::None;
                world.migration_session = 0;
                clear_migration_payload(world);
                restore_paused_state(world);
                wakes = vcpu_run_waiters(world);
            }
            _ => return Err(MigrationControlError::InvalidState),
        }
    }
    wake_waiters(wakes);
    Ok(())
}

/// Releases a migration session whose last capability handle was closed.
pub fn migration_handle_closed(session: u64) {
    let wakes;
    {
        let mut worlds = WORLDS.lock();
        let Some(world) = find_migration_world(&mut worlds, session) else {
            return;
        };
        match world.migration {
            MigrationPhase::Source(
                SourcePhase::Idle
                | SourcePhase::Tracking
                | SourcePhase::Round
                | SourcePhase::Frozen,
            ) => wakes = source_finish_abort(world),
            MigrationPhase::Source(SourcePhase::Sent) => {
                world.migration = MigrationPhase::Source(SourcePhase::InDoubt);
                clear_migration_payload(world);
                world.paused = true;
                world.control.fetch_or(WORLD_PAUSED | WORLD_MIGRATING, Ordering::Release);
                world.record.state = strat9_abi::vmm::state::PAUSED;
                wakes = vcpu_run_waiters(world);
            }
            MigrationPhase::Source(SourcePhase::InDoubt | SourcePhase::Released) => return,
            MigrationPhase::Target(
                TargetPhase::Reserved | TargetPhase::Receiving | TargetPhase::Validated,
            ) => {
                world.migration = MigrationPhase::Target(TargetPhase::Aborted);
                clear_migration_payload(world);
                restore_paused_state(world);
                wakes = vcpu_run_waiters(world);
            }
            MigrationPhase::Target(TargetPhase::Committed) => {
                world.migration = MigrationPhase::Target(TargetPhase::Runnable);
                clear_migration_payload(world);
                world.control.fetch_and(!WORLD_MIGRATING, Ordering::Release);
                wakes = vcpu_run_waiters(world);
            }
            MigrationPhase::Target(TargetPhase::Runnable | TargetPhase::Aborted) => {
                world.migration = MigrationPhase::None;
                world.migration_session = 0;
                clear_migration_payload(world);
                world.control.fetch_and(!WORLD_MIGRATING, Ordering::Release);
                wakes = vcpu_run_waiters(world);
            }
            MigrationPhase::None => return,
        }
    }
    wake_waiters(wakes);
}

/// Reads the next chunk of the source migration stream without advancing.
pub fn migration_read(session: u64, out: &mut [u8]) -> Result<usize, MigrationControlError> {
    migrate::validate_chunk(out.len()).map_err(|_| MigrationControlError::InvalidArgument)?;
    let mut worlds = WORLDS.lock();
    let world = find_migration_world(&mut worlds, session)
        .ok_or(MigrationControlError::Unknown)?;
    let phase = match world.migration {
        MigrationPhase::Source(phase) => phase,
        _ => return Err(MigrationControlError::InvalidState),
    };
    if !matches!(phase, SourcePhase::Frozen | SourcePhase::Sent) {
        return Err(MigrationControlError::InvalidState);
    }
    if !world.migration_prepared || world.migration_buffer.is_empty() {
        return Err(MigrationControlError::Busy);
    }
    let total = world.migration_buffer.len() as u64;
    let done = world.migration_transferred.min(total);
    if done >= total {
        return Ok(0);
    }
    let count = core::cmp::min(out.len() as u64, total - done) as usize;
    let start = done as usize;
    out[..count].copy_from_slice(&world.migration_buffer[start..start + count]);
    Ok(count)
}

/// Commits a chunk returned by [`migration_read`] after the user copy succeeds.
pub fn migration_read_commit(session: u64, count: usize) -> Result<(), MigrationControlError> {
    if count == 0 {
        return Ok(());
    }
    let mut worlds = WORLDS.lock();
    let world = find_migration_world(&mut worlds, session)
        .ok_or(MigrationControlError::Unknown)?;
    let phase = match world.migration {
        MigrationPhase::Source(phase) => phase,
        _ => return Err(MigrationControlError::InvalidState),
    };
    if !matches!(phase, SourcePhase::Frozen | SourcePhase::Sent) {
        return Err(MigrationControlError::InvalidState);
    }
    if !world.migration_prepared {
        return Err(MigrationControlError::Busy);
    }
    let total = world.migration_buffer.len() as u64;
    let done = world.migration_transferred.min(total);
    if count as u64 > total - done {
        return Err(MigrationControlError::InvalidArgument);
    }
    world.migration_transferred += count as u64;
    if phase == SourcePhase::Frozen
        && count > 0
        && total > 0
        && world.migration_transferred >= total
    {
        world.migration = MigrationPhase::Source(
            SourcePhase::Frozen
                .transition(SourcePhase::Sent)
                .map_err(|_| MigrationControlError::InvalidState)?,
        );
    }
    Ok(())
}

/// Appends a chunk to the target migration stream.
pub fn migration_write(session: u64, data: &[u8]) -> Result<(), MigrationControlError> {
    migrate::validate_chunk(data.len()).map_err(|_| MigrationControlError::InvalidArgument)?;
    let mut worlds = WORLDS.lock();
    let world = find_migration_world(&mut worlds, session)
        .ok_or(MigrationControlError::Unknown)?;
    let phase = match world.migration {
        MigrationPhase::Target(phase) => phase,
        _ => return Err(MigrationControlError::InvalidState),
    };
    if !matches!(phase, TargetPhase::Reserved | TargetPhase::Receiving) {
        return Err(MigrationControlError::InvalidState);
    }
    let new_len = world
        .migration_buffer
        .len()
        .checked_add(data.len())
        .ok_or(MigrationControlError::InvalidArgument)?;
    if new_len as u64 > VMM_SNAPSHOT_MAX_BYTES {
        return Err(MigrationControlError::InvalidArgument);
    }
    if phase == TargetPhase::Reserved {
        world.migration = MigrationPhase::Target(
            TargetPhase::Reserved
                .transition(TargetPhase::Receiving)
                .map_err(|_| MigrationControlError::InvalidState)?,
        );
    }
    world.migration_buffer.extend_from_slice(data);
    world.migration_transferred += data.len() as u64;
    world.migration_total_bytes = new_len as u64;
    Ok(())
}

/// Returns the status of a migration session.
pub fn migration_status(session: u64) -> Result<VmmMigrationStatus, MigrationControlError> {
    let mut worlds = WORLDS.lock();
    let world = find_migration_world(&mut worlds, session)
        .ok_or(MigrationControlError::Unknown)?;
    let direction = match world.migration {
        MigrationPhase::Source(_) => migration_direction::SOURCE,
        MigrationPhase::Target(_) => migration_direction::TARGET,
        MigrationPhase::None => return Err(MigrationControlError::InvalidState),
    };
    Ok(VmmMigrationStatus {
        abi_version: VMM_MIGRATION_VERSION,
        direction,
        phase: phase_code(world.migration),
        flags: 0,
        session_id: session,
        total_bytes: world.migration_total_bytes,
        transferred_bytes: world.migration_transferred,
        checksum: world.migration_checksum,
        reserved: 0,
    })
}

/// Frees all entries (tests and kernel shutdown).
pub fn clear() {
    let worlds: WorldMap = {
        let mut guard = WORLDS.lock();
        core::mem::take(&mut *guard)
    };
    for (id, mut world) in worlds {
        release_host_iommu_domains(id);
        release_iommu_reservations(id);
        world.iommu.destroy();
        if let Some(memory) = world.memory {
            memory.destroy();
        }
    }
}
