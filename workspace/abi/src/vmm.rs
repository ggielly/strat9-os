// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2023-26 Guillaume Gielly
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! s9vm : ABI structures of the virtualization system.
//!
//! All structures are `#[repr(C)]`, versioned by
//! [`VMM_ABI_VERSION`] and fixed-size. World and vCPU identifiers are diagnostic
//! integers exposed by snapshot/event structures; they are never capability
//! handles and are never accepted in place of a handle by `SYS_VMM_*`.
//!
//! Invariants:
//! - a client checks `abi_version` before any use;
//! - the kernel refuses an unexpected size or version;
//! - any evolution adds fields **at the end** of the structure and
//!   increments the version.

/// Version of the s9vm ABI. Increment on every structure change.
///
/// Version 4 is append-only over version 3: it adds [`VmmVcpuInfo`] and the
/// per-vCPU introspection syscalls (`SYS_VMM_VCPU_LIST`, `SYS_VMM_VCPU_REGS`)
/// without changing any existing structure.
///
/// Version 5 is append-only over version 4: it adds [`VmmCpuidPolicy`] and the
/// `SYS_VMM_SET_CPUID_POLICY` (573) syscall that installs it. No existing
/// structure changed.
///
/// Version 6 is append-only over version 5: it adds [`VmmIommuMap`] and the
/// `SYS_VMM_MAP_IOMMU` (572) syscall that programs the per-world device
/// translation domain. No existing structure changed.
///
/// Version 7 is append-only over version 6: it adds the guest boot hand-off
/// calls `SYS_VMM_BOOT_PARAMS` (590), `SYS_VMM_LOAD_MODULE` (591),
/// `SYS_VMM_SET_CMDLINE` (592), and `SYS_VMM_LOAD_DISK` (593). No existing
/// structure changed.
///
/// Version 8 is append-only over version 7: it adds the guest display console
/// calls `SYS_VMM_DISPLAY_INFO` (605), `SYS_VMM_DISPLAY_READ` (606) and
/// `SYS_VMM_DISPLAY_INPUT` (607) with their dedicated
/// [`VMM_DISPLAY_ABI_VERSION`], plus the chunked disk provisioning calls
/// `SYS_VMM_DISK_BEGIN` (608) and `SYS_VMM_DISK_WRITE` (609) for guest disks
/// larger than [`VMM_DISK_MAX_BYTES`]. No existing structure changed.
///
/// Version 9 is append-only over version 8: it adds the Linux `bzImage` loader
/// call `SYS_VMM_LOAD_LINUX` (616) with [`VmmLinuxRequest`] and
/// [`VmmLinuxInfo`], and defines the first reserved flag bit of [`VmmRegs`]
/// ([`regs_flags::BOOT_PROTOCOL_64`]). No existing structure size changed.
pub const VMM_ABI_VERSION: u32 = 9;

/// Optional flags of [`VmmRegs::flags`].
///
/// The field was reserved (zero) before version 9; the bits below are the only
/// defined ones. Other bits must be zero.
pub mod regs_flags {
    /// Enter the 64-bit x86 boot protocol state: `CS = 0x10`,
    /// `DS = ES = SS = 0x18` and `GDTR` pointing at the loader GDT
    /// (`0x6000`, limit 23). The kernel still takes `RIP`, `RSP`, `RSI`
    /// (boot parameters), `CR3` and the control registers from the rest of
    /// [`VmmRegs`].
    pub const BOOT_PROTOCOL_64: u32 = 1 << 0;
    /// Every defined bit.
    pub const ALL: u32 = BOOT_PROTOCOL_64;
}

/// Maximum number of registers exposed by [`VmmRegs`] (general-purpose registers).
pub const VMM_REG_COUNT: usize = 16;
/// Maximum length of a world name.
pub const VMM_NAME_MAX: usize = 32;
/// Upper bound on the number of worlds the kernel can report in one
/// `SYS_VMM_LIST` call. A caller must size its buffer for at most this many
/// [`VmmWorldEntry`] values; the kernel may return fewer.
pub const VMM_LIST_MAX: usize = 64;
/// Upper bound on the number of vCPU entries written by one
/// `SYS_VMM_VCPU_LIST` call.
///
/// This mirrors the kernel bound on the number of vCPUs of a single world
/// (32), which the kernel clamps `capacity` to. A listing scoped to one world
/// therefore never needs more storage than this; a global listing (handle 0)
/// may still report more vCPUs across several worlds, and the return value is
/// the true total.
pub const VMM_VCPU_LIST_MAX: usize = 32;

/// Maximum number of initrd/module entries published in the boot parameters.
pub const VMM_MAX_MODULES: usize = 4;
/// Maximum size in bytes of one module copied by `SYS_VMM_LOAD_MODULE` (16 MiB).
///
/// This matches the kernel's single `UserSlice` bound; larger transfers must be
/// split by the caller.
pub const VMM_MODULE_MAX_BYTES: usize = 16 * 1024 * 1024;
/// Maximum command-line length accepted by `SYS_VMM_SET_CMDLINE`.
pub const VMM_CMDLINE_MAX: usize = 256;
/// Maximum number of bytes mapped by one `SYS_VMM_MAP_IOMMU` call (1 GiB).
///
/// A call is bounded so a single syscall can never walk an unbounded IOVA
/// range under the world registry lock; larger assignments are split by the
/// caller.
pub const VMM_IOMMU_MAX_MAP_BYTES: u64 = 1 << 30;

/// Sector size of the world block device (virtio-blk), in bytes.
pub const VMM_DISK_SECTOR_SIZE: u64 = 512;
/// Capacity a world block device has after `SYS_VMM_LOAD_DISK`, in bytes.
///
/// The block device starts smaller (64 KiB in the current engine) and a disk
/// image grows it; the load call never shrinks it and always leaves at least
/// this capacity, zero-filled after the image, so a guest sees a stable
/// 128 KiB (256-sector) disk for small images.
pub const VMM_DISK_DEFAULT_BYTES: u64 = 128 * 1024;
/// Maximum size of one `SYS_VMM_LOAD_DISK` image, and of one
/// `SYS_VMM_DISK_WRITE` chunk (16 MiB, the single-`UserSlice` bound).
pub const VMM_DISK_MAX_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum total size of a world disk provisioned through the chunked calls
/// `SYS_VMM_DISK_BEGIN` (608) and `SYS_VMM_DISK_WRITE` (609), in bytes
/// (512 MiB).
///
/// The whole disk is backed by a kernel heap vector, so this bound caps host
/// memory a single world can pin for storage (the guest RAM quota is a
/// separate 1 GiB budget). `SYS_VMM_DISK_BEGIN` allocates fallibly and fails
/// with `ENOMEM` instead of exhausting the heap.
pub const VMM_DISK_MAX_CHUNKED_BYTES: u64 = 512 * 1024 * 1024;

/// Register block shared between `SYS_VMM_SET_REGS` and `SYS_VMM_GET_REGS`.
///
/// Size: 184 bytes. The order follows the usual save order
/// (`rax`, `rbx`, …); `rsp` and `rip` are included.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VmmRegs {
    pub abi_version: u32,
    pub flags: u32,
    pub rax: u64,
    pub rbx: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub rbp: u64,
    pub rsp: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub rip: u64,
    pub rflags: u64,
    pub cr0: u64,
    pub cr3: u64,
    pub cr4: u64,
    pub efer: u64,
}

/// States of a world, exposed by [`VmmInfo::state`].
pub mod state {
    /// World created, no vCPU running.
    pub const CREATED: u32 = 0;
    /// World running.
    pub const RUNNING: u32 = 1;
    /// World paused.
    pub const PAUSED: u32 = 2;
    /// World stopped.
    pub const STOPPED: u32 = 3;
    /// World in error.
    pub const FAILED: u32 = 4;
}

/// Snapshot of a world.
///
/// Size: 96 bytes. `vmm_id == 0` is reserved for the global engine summary
/// (state, number of vCPUs, counters).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VmmInfo {
    pub abi_version: u32,
    pub state: u32,
    /// Diagnostic world identifier; not a capability handle.
    pub vmm_id: u64,
    pub silo_id: u32,
    pub vcpu_count: u32,
    pub exit_total: u64,
    pub ept_violations: u64,
    pub mmio_emulations: u64,
    pub irq_injected: u64,
    pub mapped_pages: u64,
    pub name: [u8; VMM_NAME_MAX],
}

/// Nature of an event reported to the policy world.
pub mod exit_kind {
    /// MMIO read to emulate.
    pub const MMIO_READ: u32 = 1;
    /// MMIO write to emulate.
    pub const MMIO_WRITE: u32 = 2;
    /// Access to an I/O port.
    pub const IO_PORT: u32 = 3;
    /// Guest `hlt`.
    pub const HALT: u32 = 4;
    /// Second-level translation violation.
    pub const TRANSLATION: u32 = 5;
    /// Exception or NMI.
    pub const EXCEPTION: u32 = 6;
    /// Other exit to be handled by the policy.
    pub const OTHER: u32 = 7;
    /// Guest time slice expired (VMX preemption timer).
    pub const PREEMPTION_TIMER: u32 = 8;
}

/// Exit event reported to the policy world.
///
/// Size: 48 bytes.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VmmExitEvent {
    pub abi_version: u32,
    /// One of the [`exit_kind`] constants.
    pub kind: u32,
    /// Diagnostic vCPU identifier; not a capability handle.
    pub vcpu_id: u64,
    /// Guest physical address concerned (0 if not applicable).
    pub gpa: u64,
    /// Access width (1, 2, 4, 8) for MMIO/PIO, 0 otherwise.
    pub size: u32,
    pub flags: u32,
    /// Value read or to be written for MMIO/PIO.
    ///
    /// For an `OUT` I/O-port exit it is the data the guest wrote (already
    /// truncated to `size`), so the policy can consume it without reading the
    /// vCPU registers. For an `IN` exit it is zero and the policy supplies the
    /// value through `SYS_VMM_EXIT_COMPLETE`.
    pub value: u64,
    /// I/O port for [`exit_kind::IO_PORT`].
    pub port: u32,
    /// Length in bytes of the faulting instruction.
    ///
    /// A policy must advance the guest RIP by this value when completing an
    /// I/O-port exit (the hardware leaves `GUEST_RIP` at the instruction).
    /// Zero when not applicable.
    pub instruction_length: u32,
}

/// One world entry returned by `SYS_VMM_LIST` (584).
///
/// Size: 72 bytes, alignment 8. The name is a fixed 32-byte, zero-padded
/// buffer that is **not necessarily NUL-terminated**: `name_len` gives the
/// usable length and is always `<= VMM_NAME_MAX`. Reserved fields must be
/// ignored by callers and are zeroed by the kernel.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VmmWorldEntry {
    pub abi_version: u32,
    /// One of the [`state`] constants.
    pub state: u32,
    /// Diagnostic world identifier; not a capability handle.
    pub vmm_id: u64,
    pub silo_id: u32,
    pub vcpu_count: u32,
    pub mapped_pages: u64,
    pub name: [u8; VMM_NAME_MAX],
    /// Usable bytes in `name`, clamped to [`VMM_NAME_MAX`].
    pub name_len: u32,
    pub reserved: u32,
}

impl VmmWorldEntry {
    /// Returns the usable name bytes, never more than [`VMM_NAME_MAX`].
    ///
    /// A kernel-provided entry always satisfies `name_len <= VMM_NAME_MAX`;
    /// clamping here keeps the accessor safe for a hostile/forged entry.
    pub fn name_slice(&self) -> &[u8] {
        let length = (self.name_len as usize).min(VMM_NAME_MAX);
        &self.name[..length]
    }
}

/// Cumulative counters of a world returned by `SYS_VMM_STATS` (585).
///
/// Size: 96 bytes, alignment 8. The counters are diagnostics only and are
/// monotonic except `exits_pending`, which is a queue depth at call time.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VmmWorldStats {
    pub abi_version: u32,
    /// 1 when the world is paused, 0 otherwise.
    pub paused: u32,
    /// Diagnostic world identifier; not a capability handle.
    pub vmm_id: u64,
    /// `RUN` calls that reached the hardware.
    pub runs: u64,
    /// Exits handed to the policy through the event queue.
    pub policy_exits: u64,
    /// Exits replayed in the kernel by the device model.
    pub emulated_exits: u64,
    /// Replayed I/O instructions.
    pub emulated_io: u64,
    /// Replayed MMIO accesses.
    pub emulated_mmio: u64,
    /// Replayed MSR accesses.
    pub emulated_msr: u64,
    /// Interrupts injected into the guest.
    pub injected_interrupts: u64,
    /// Times interrupt-window exiting was armed.
    pub windows_armed: u64,
    /// Guest time slices that expired (preemption timer).
    pub timer_exits: u64,
    /// Exit events queued and not yet consumed by the policy.
    pub exits_pending: u64,
}

/// Result of `SYS_VMM_LOAD_IMAGE` (586).
///
/// Size: 40 bytes, alignment 8. All addresses are guest-physical. `entry` is
/// the relocated entry point the policy must load into the vCPU `RIP`; the
/// span is the page-aligned footprint actually reserved in the world, holes
/// included.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VmmImageInfo {
    /// ABI version of the structure.
    pub abi_version: u32,
    /// Reserved, zeroed by the kernel.
    pub reserved: u32,
    /// Guest-physical entry point.
    pub entry: u64,
    /// Guest-physical base the image was loaded at.
    pub image_base: u64,
    /// Lowest guest-physical address covered (inclusive).
    pub span_min: u64,
    /// Highest guest-physical address covered (exclusive).
    pub span_max: u64,
}

/// Version of the Linux boot-protocol loader structures ([`VmmLinuxRequest`],
/// [`VmmLinuxInfo`]). Independent of [`VMM_ABI_VERSION`] so the two evolve
/// separately.
pub const VMM_LINUX_ABI_VERSION: u32 = 1;

/// Maximum size of a Linux `bzImage` accepted by `SYS_VMM_LOAD_LINUX`
/// (16 MiB, the single `UserSlice` bound).
pub const VMM_LINUX_IMAGE_MAX: usize = 16 * 1024 * 1024;

/// Maximum size of the Linux kernel command line (including its NUL).
///
/// Mirrors the 2 KiB command-line buffer of the boot-protocol loader.
pub const VMM_LINUX_CMDLINE_MAX: usize = 2048;

/// Maximum size of the optional Linux initrd accepted by `SYS_VMM_LOAD_LINUX`
/// (16 MiB, the single `UserSlice` bound).
pub const VMM_LINUX_INITRD_MAX: usize = 16 * 1024 * 1024;

/// Request of `SYS_VMM_LOAD_LINUX` (616): load a Linux `bzImage` (64-bit boot
/// protocol) into a world.
///
/// Size: 56 bytes, alignment 8. `abi_version` must be
/// [`VMM_LINUX_ABI_VERSION`]; `reserved` must be zero. The image and command
/// line pointers reference caller buffers copied before any guest page is
/// mapped. `initrd_len == 0` means "no initrd" and `initrd_ptr` is ignored.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VmmLinuxRequest {
    /// [`VMM_LINUX_ABI_VERSION`].
    pub abi_version: u32,
    /// Reserved, must be zero.
    pub reserved: u32,
    /// User pointer to the `bzImage` bytes.
    pub image_ptr: u64,
    /// Image length in bytes (1..=[`VMM_LINUX_IMAGE_MAX`]).
    pub image_len: u64,
    /// User pointer to the command line bytes.
    pub cmdline_ptr: u64,
    /// Command line length in bytes (0..=[`VMM_LINUX_CMDLINE_MAX`]); a
    /// terminating NUL is appended when absent.
    pub cmdline_len: u64,
    /// User pointer to the optional initrd bytes (ignored when length is 0).
    pub initrd_ptr: u64,
    /// Initrd length in bytes (0..=[`VMM_LINUX_INITRD_MAX`]).
    pub initrd_len: u64,
}

static_assertions::assert_eq_size!(VmmLinuxRequest, [u8; 56]);
static_assertions::const_assert_eq!(core::mem::align_of::<VmmLinuxRequest>(), 8);

/// Result of `SYS_VMM_LOAD_LINUX` (616): the 64-bit boot-protocol hand-off
/// state of the loaded Linux kernel.
///
/// Size: 88 bytes, alignment 8. All addresses are guest-physical. The policy
/// loads `entry` into `RIP`, `stack_top` into `RSP`, `boot_params_gpa` into
/// `RSI`, `cr3` into `CR3`, and enters long mode with `regs_flags::
/// BOOT_PROTOCOL_64` (so the kernel installs the `CS = 0x10`,
/// `DS/ES/SS = 0x18` segments and the GDT at `gdt_gpa`). `kernel_base` and
/// `kernel_end` delimit the `init_size` runtime window; `initrd_gpa` is zero
/// when no initrd was loaded; `span_min`/`span_max` bound every guest RAM
/// range mapped by this call.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VmmLinuxInfo {
    /// ABI version of the loader structures ([`VMM_LINUX_ABI_VERSION`]).
    pub abi_version: u32,
    /// Byte limit of the boot GDT.
    pub gdt_limit: u32,
    /// Guest-physical 64-bit entry point (`kernel_base + 0x200`).
    pub entry: u64,
    /// Guest-physical `struct boot_params` zero page.
    pub boot_params_gpa: u64,
    /// Guest-physical boot GDT.
    pub gdt_gpa: u64,
    /// Initial `%rsp`.
    pub stack_top: u64,
    /// Guest page-table root (`CR3`).
    pub cr3: u64,
    /// Protected-mode kernel load address.
    pub kernel_base: u64,
    /// End of the `init_size` runtime window.
    pub kernel_end: u64,
    /// Guest-physical initrd address (0 when none).
    pub initrd_gpa: u64,
    /// Lowest guest-physical address mapped by the load (inclusive).
    pub span_min: u64,
    /// Highest guest-physical address mapped by the load (exclusive).
    pub span_max: u64,
}

static_assertions::assert_eq_size!(VmmLinuxInfo, [u8; 88]);
static_assertions::const_assert_eq!(core::mem::align_of::<VmmLinuxInfo>(), 8);

/// Kind of [`VmmVcpuInfo::flags`] bits.
///
/// All other bits are reserved: the kernel zeroes them and a caller must
/// ignore them.
pub mod vcpu_flags {
    /// A hardware context exists for this vCPU (at least one `RUN` started).
    pub const HARDWARE_READY: u32 = 1 << 0;
    /// A `RUN` request is pending or a guest entry is currently executing.
    pub const EXECUTING: u32 = 1 << 1;
    /// An NMI is pending delivery at the next guest entry.
    pub const PENDING_NMI: u32 = 1 << 2;
    /// Every defined bit; reserved bits are never set.
    pub const ALL: u32 = HARDWARE_READY | EXECUTING | PENDING_NMI;
}

/// One vCPU entry returned by `SYS_VMM_VCPU_LIST` (588).
///
/// Size: 32 bytes, alignment 8. Entries are self-describing through
/// `abi_version`; `reserved` is zeroed by the kernel and must be ignored by
/// callers. `vmm_id` and `vcpu_id` are diagnostic identifiers also exposed by
/// snapshots/events; they are not capability handles and cannot be passed back
/// to `SYS_VMM_*` as handles.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VmmVcpuInfo {
    /// ABI version of the structure.
    pub abi_version: u32,
    /// [`vcpu_flags`] bits.
    pub flags: u32,
    /// Opaque identifier of the owning world (never 0).
    pub vmm_id: u64,
    /// Opaque identifier of the vCPU (never 0).
    pub vcpu_id: u64,
    /// Guest APIC identifier of this vCPU.
    pub apic_id: u32,
    /// Reserved, zeroed by the kernel.
    pub reserved: u32,
}

// The wire layout is part of the ABI: fail the build if it drifts.
static_assertions::assert_eq_size!(VmmVcpuInfo, [u8; 32]);
static_assertions::const_assert_eq!(core::mem::align_of::<VmmVcpuInfo>(), 8);

/// Guest CPU description installed by `SYS_VMM_SET_CPUID_POLICY` (573).
///
/// Size: 56 bytes, alignment 4. This is a **compact, mask-based** form: the
/// vendor string and the brand string are fixed by the engine (they identify
/// s9vm and never a real vendor), so a policy only carries the parts a caller
/// may tune : leaf ranges, version signature, topology counts and feature
/// masks.
///
/// The caller must set `abi_version` to [`VMM_ABI_VERSION`]; `flags` and
/// `reserved` are reserved and must be zero (the kernel rejects any other
/// value). A zero numeric field or feature mask keeps the engine default, so a
/// caller may tune only what it cares about. A leaf range must fall inside the
/// leaves the engine implements (an out-of-range value is rejected rather than
/// silently clamped), and a feature bit the engine refuses : nested
/// virtualization, for instance : is silently cleared.
///
/// The structure is per world: every vCPU of a world observes the same CPU.
/// Replacing a policy applies to the next guest entry.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VmmCpuidPolicy {
    /// ABI version of the structure ([`VMM_ABI_VERSION`]).
    pub abi_version: u32,
    /// Reserved, must be zero.
    pub flags: u32,
    /// Highest basic leaf, `CPUID.0:EAX` (0 = engine default).
    pub max_basic_leaf: u32,
    /// Highest extended leaf, `CPUID.0x8000_0000:EAX` (0 = engine default).
    pub max_extended_leaf: u32,
    /// Guest family (0 = engine default).
    pub family: u32,
    /// Guest model (0 = engine default).
    pub model: u32,
    /// Guest stepping (0 = engine default).
    pub stepping: u32,
    /// Physical cores per package (0 = engine default).
    pub cores: u32,
    /// Threads per core (0 = engine default).
    pub threads: u32,
    /// `CPUID.1:ECX` mask.
    pub leaf1_ecx: u32,
    /// `CPUID.1:EDX` mask.
    pub leaf1_edx: u32,
    /// `CPUID.0x8000_0001:ECX` mask.
    pub extended1_ecx: u32,
    /// `CPUID.0x8000_0001:EDX` mask.
    pub extended1_edx: u32,
    /// Reserved, must be zero.
    pub reserved: u32,
}

static_assertions::assert_eq_size!(VmmCpuidPolicy, [u8; 56]);
static_assertions::const_assert_eq!(core::mem::align_of::<VmmCpuidPolicy>(), 4);

/// Operation and validation flags of [`VmmIommuMap`].
pub mod iommu_flags {
    /// Install the IOVA range: the domain maps every page to the host frame
    /// backing that guest-physical address.
    pub const MAP: u32 = 1 << 0;
    /// Remove the IOVA range previously installed by [`MAP`].
    pub const UNMAP: u32 = 1 << 1;
    /// The range must be mapped with 2 MiB leaves: IOVA, length and backing
    /// host addresses must be 2 MiB aligned/contiguous. Without this flag the
    /// kernel installs 4 KiB leaves.
    pub const REQUIRE_2M: u32 = 1 << 2;
    /// Every defined bit; reserved bits are never set.
    pub const ALL: u32 = MAP | UNMAP | REQUIRE_2M;
}

/// Request of `SYS_VMM_MAP_IOMMU` (572): program the device translation
/// domain of a world.
///
/// Size: 40 bytes, alignment 8. The structure is self-describing through
/// `abi_version`; `reserved` must be zero and is rejected otherwise.
///
/// The `iova` is the address the **device** uses, not the guest physical
/// address: for a passthrough device the two are equal only when the guest
/// does not see a virtual IOMMU. The kernel resolves each IOVA page through
/// the world's guest memory map and installs the resulting host frame in the
/// world's IOMMU domain; no host address is ever returned to userspace.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VmmIommuMap {
    /// ABI version of the structure ([`VMM_ABI_VERSION`]).
    pub abi_version: u32,
    /// [`iommu_flags`] bits; exactly one of `MAP`/`UNMAP` must be set.
    pub flags: u32,
    /// PCI segment/bus/device/function identifier of the assigned device.
    pub device: u32,
    /// Permission bits of the mapping: 1 = read, 2 = write, 4 = execute
    /// (same encoding as the second-level entries). Must be 1..=7 for `MAP`.
    pub perms: u32,
    /// Device-visible base address (4 KiB aligned; 2 MiB aligned when
    /// [`iommu_flags::REQUIRE_2M`] is set).
    pub iova: u64,
    /// Length in bytes, bounded by [`VMM_IOMMU_MAX_MAP_BYTES`].
    pub length: u64,
    /// Reserved, must be zero.
    pub reserved: u64,
}

static_assertions::assert_eq_size!(VmmIommuMap, [u8; 40]);
static_assertions::const_assert_eq!(core::mem::align_of::<VmmIommuMap>(), 8);

/// Flags of [`VmmIommuPassthrough`].
pub mod iommu_passthrough_flags {
/// Enable identity passthrough for the device; clear to disable it.
pub const ENABLE: u32 = 1 << 0;
/// Every defined bit.
pub const ALL: u32 = ENABLE;
}

/// Request of `SYS_VMM_IOMMU_PASSTHROUGH` (598): enable or disable identity
/// IOMMU passthrough for one assigned device of a world.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VmmIommuPassthrough {
/// ABI version of the structure ([`VMM_ABI_VERSION`]).
pub abi_version: u32,
/// [`iommu_passthrough_flags`] bits (`ENABLE` set = enable).
pub flags: u32,
/// PCI segment/bus/device/function identifier of the device.
pub device: u32,
/// Device-visible permissions (1 = read, 2 = write, 4 = execute), required
/// to be 1..=7 when enabling, ignored when disabling.
pub perms: u32,
/// Reserved, must be zero.
pub reserved: u64,
}

static_assertions::assert_eq_size!(VmmIommuPassthrough, [u8; 24]);
static_assertions::const_assert_eq!(core::mem::align_of::<VmmIommuPassthrough>(), 8);

// ── Guest display console (s9vm v1) ─────────────────────────────────────────
//
// v1 targets x86 16/32-bit BIOS guests: VGA text mode first, then VBE pixel
// mode in a later phase. Windows/UEFI/OVMF guests are out of scope for v1.
// The boot/firmware side (phase 0) lives on a separate branch.

/// ABI version of the display structures (`VmmDisplayInfo`,
/// `VmmDisplayReadRequest`).
pub const VMM_DISPLAY_ABI_VERSION: u32 = 1;
/// Display mode: no readable guest framebuffer.
pub const VMM_DISPLAY_MODE_OFF: u32 = 0;
/// Display mode: VGA text cell grid.
pub const VMM_DISPLAY_MODE_TEXT: u32 = 1;
/// Display mode: packed pixel framebuffer (reserved for a later phase).
pub const VMM_DISPLAY_MODE_PIXELS: u32 = 2;
/// Cell format: one `u16` little-endian per cell, low byte = character,
/// high byte = attribute.
pub const VMM_DISPLAY_FORMAT_TEXT_CELLS: u32 = 0;
/// Pixel format: bytes `B, G, R, X` (X ignored).
pub const VMM_DISPLAY_FORMAT_XRGB8888: u32 = 1;
/// The text cursor is visible.
pub const VMM_DISPLAY_FLAG_CURSOR: u32 = 1 << 0;
/// The update covers the whole display; `rects` carries a single full-screen
/// rectangle.
pub const VMM_DISPLAY_FLAG_FULL: u32 = 1 << 1;
/// An absolute pointer (virtio tablet) is ready: input events with the
/// absolute bit are delivered to the guest. Dynamic; clear while the guest
/// driver has not initialized the tablet.
pub const VMM_DISPLAY_FLAG_ABSOLUTE: u32 = 1 << 2;
/// Maximum number of dirty rectangles carried in [`VmmDisplayInfo::rects`].
pub const VMM_DISPLAY_MAX_RECTS: usize = 16;
/// Maximum number of bytes returned by one `SYS_VMM_DISPLAY_READ` call.
pub const VMM_DISPLAY_MAX_READ: u32 = 64 * 1024;

/// Rectangle of the display, in cells for [`VMM_DISPLAY_MODE_TEXT`].
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VmmDisplayRect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

/// Display snapshot returned by `SYS_VMM_DISPLAY_INFO` (605).
///
/// Size: 300 bytes, alignment 4. `rects[..rect_count]` lists the regions
/// changed since the previous `INFO`; when `flags` carries
/// [`VMM_DISPLAY_FLAG_FULL`] the list is one full-screen rectangle.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VmmDisplayInfo {
    pub abi_version: u32,
    /// One of the `VMM_DISPLAY_MODE_*` constants.
    pub mode: u32,
    /// One of the `VMM_DISPLAY_FORMAT_*` constants.
    pub format: u32,
    /// `VMM_DISPLAY_FLAG_*` bits.
    pub flags: u32,
    /// Monotonic sync sequence; changes whenever the display changes.
    pub seq: u32,
    pub width: u32,
    pub height: u32,
    /// Row stride in bytes to pass to `SYS_VMM_DISPLAY_READ`.
    pub stride: u32,
    pub cursor_x: u32,
    pub cursor_y: u32,
    pub rect_count: u32,
    pub rects: [VmmDisplayRect; VMM_DISPLAY_MAX_RECTS],
}

/// Request of `SYS_VMM_DISPLAY_READ` (606).
///
/// Size: 32 bytes, alignment 4. The rectangle is in cells (text mode) or
/// pixels (pixel mode). `seq` must equal the latest [`VmmDisplayInfo::seq`],
/// otherwise the call fails with `EAGAIN` so the caller refreshes `INFO`.
/// `offset` is a byte offset into the rectangle's row-major payload; it may
/// fall in the middle of a cell as the read is byte-addressed.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VmmDisplayReadRequest {
    pub abi_version: u32,
    pub seq: u32,
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
    pub offset: u32,
    pub reserved: u32,
}

/// Input event kind: key transition.
pub const VMM_DISPLAY_INPUT_KEY: u8 = 0;
/// Input event kind: pointer motion/buttons/wheel.
pub const VMM_DISPLAY_INPUT_POINTER: u8 = 1;
/// Input event kind: release all keyboard/pointer state.
pub const VMM_DISPLAY_INPUT_RELEASE_ALL: u8 = 2;

/// One input event submitted by `SYS_VMM_DISPLAY_INPUT` (607).
///
/// Size: 16 bytes, alignment 4.
///
/// - `KEY`: `flags` bit 0 = key down, `code` = PS/2 set-1 scancode.
/// - `POINTER`: `flags` bit 0 = absolute, bit 1 = left button, bit 2 = right
///   button, bit 3 = middle button, bit 4 = wheel; `x`/`y` are coordinates or
///   deltas, `data` is the wheel delta.
/// - `RELEASE_ALL`: `flags` must be 0.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VmmDisplayInputEvent {
    pub kind: u8,
    pub flags: u8,
    pub code: u16,
    pub x: i32,
    pub y: i32,
    pub data: i32,
}

static_assertions::assert_eq_size!(VmmDisplayRect, [u8; 16]);
static_assertions::const_assert_eq!(core::mem::align_of::<VmmDisplayRect>(), 4);
static_assertions::assert_eq_size!(VmmDisplayInfo, [u8; 300]);
static_assertions::const_assert_eq!(core::mem::align_of::<VmmDisplayInfo>(), 4);
static_assertions::assert_eq_size!(VmmDisplayReadRequest, [u8; 32]);
static_assertions::const_assert_eq!(core::mem::align_of::<VmmDisplayReadRequest>(), 4);
static_assertions::assert_eq_size!(VmmDisplayInputEvent, [u8; 16]);
static_assertions::const_assert_eq!(core::mem::align_of::<VmmDisplayInputEvent>(), 4);

/// Maximum encoded snapshot size exchanged by the snapshot syscalls.
pub const VMM_SNAPSHOT_MAX_BYTES: u64 = 16 * 1024 * 1024;
/// Snapshot format version carried in the stream header (8 omits HPA).
pub const VMM_SNAPSHOT_FORMAT_VERSION: u32 = 8;

/// Summary of a snapshot stream (introspection ABI).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VmmSnapshotInfo {
    pub abi_version: u32,
    pub format_version: u32,
    pub vcpu_count: u32,
    pub flags: u32,
    pub memory_bytes: u64,
    pub device_bytes: u64,
    pub total_bytes: u64,
}

static_assertions::assert_eq_size!(VmmSnapshotInfo, [u8; 40]);
static_assertions::const_assert_eq!(core::mem::align_of::<VmmSnapshotInfo>(), 8);

/// APICv capability: virtual-APIC page is modeled.
pub const VMM_APICV_VIRTUAL_APIC: u32 = 1 << 0;
/// APICv capability: virtual interrupt delivery (`VIRR -> VISR`).
pub const VMM_APICV_VIRTUAL_INTERRUPT_DELIVERY: u32 = 1 << 1;
/// APICv capability: posted-interrupt descriptor and notifications.
pub const VMM_APICV_POSTED_INTERRUPTS: u32 = 1 << 2;
/// Default notification vector used by the APICv model.
pub const VMM_APICV_NOTIFICATION_VECTOR: u8 = 0xFE;

/// APICv diagnostics of one vCPU.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VmmApicvInfo {
    pub abi_version: u32,
    /// Bitmask of [`VMM_APICV_VIRTUAL_APIC`], ... capabilities.
    pub flags: u32,
    /// Notification vector programmed in the posted descriptor.
    pub notification_vector: u32,
    /// Vectors pending in PIR + virtual IRR.
    pub pending_vectors: u32,
    /// Vectors delivered so far through virtual delivery / posted path.
    pub delivered_vectors: u32,
    pub reserved: u32,
}

static_assertions::assert_eq_size!(VmmApicvInfo, [u8; 24]);
static_assertions::const_assert_eq!(core::mem::align_of::<VmmApicvInfo>(), 4);

/// Version of the migration ABI (independent of [`VMM_ABI_VERSION`]).
pub const VMM_MIGRATION_VERSION: u32 = 1;
/// Maximum payload of one `READ` or `WRITE` call.
pub const VMM_MIGRATION_MAX_CHUNK: u64 = 1024 * 1024;

/// Direction bits passed to `SYS_VMM_MIG_OPEN`.
pub mod migration_direction {
    pub const SOURCE: u32 = 1 << 0;
    pub const TARGET: u32 = 1 << 1;
    pub const ALL: u32 = SOURCE | TARGET;
}

/// Control commands of `SYS_VMM_MIG_CTL`.
pub mod migration_ctl {
    pub const FREEZE: u32 = 1;
    pub const VALIDATE: u32 = 2;
    pub const COMMIT: u32 = 3;
    pub const ACTIVATE: u32 = 4;
    pub const ABORT: u32 = 5;
    pub const RELEASE: u32 = 6;
    pub const ALL: u32 = 0x3f;
}

/// Phase codes reported by [`VmmMigrationStatus`].
pub mod migration_phase {
    pub const SOURCE_IDLE: u32 = 1;
    pub const SOURCE_TRACKING: u32 = 2;
    pub const SOURCE_ROUND: u32 = 3;
    pub const SOURCE_FROZEN: u32 = 4;
    pub const SOURCE_SENT: u32 = 5;
    pub const SOURCE_IN_DOUBT: u32 = 6;
    pub const SOURCE_RELEASED: u32 = 7;
    pub const TARGET_RESERVED: u32 = 16;
    pub const TARGET_RECEIVING: u32 = 17;
    pub const TARGET_VALIDATED: u32 = 18;
    pub const TARGET_COMMITTED: u32 = 19;
    pub const TARGET_RUNNABLE: u32 = 20;
    pub const TARGET_ABORTED: u32 = 21;
}

/// Request of `SYS_VMM_MIG_CTL` (618).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VmmMigrationCtl {
    pub abi_version: u32,
    pub command: u32,
    pub arg: u64,
}

static_assertions::assert_eq_size!(VmmMigrationCtl, [u8; 16]);
static_assertions::const_assert_eq!(core::mem::align_of::<VmmMigrationCtl>(), 8);

/// Reserved migration stream header (v1 carries progress in
/// [`VmmMigrationStatus`] and does not put this record on the wire).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VmmMigrationHeader {
    pub abi_version: u32,
    pub direction: u32,
    pub session_id: u64,
    pub total_bytes: u64,
    pub checksum: u32,
    pub reserved: u32,
}

static_assertions::assert_eq_size!(VmmMigrationHeader, [u8; 32]);
static_assertions::const_assert_eq!(core::mem::align_of::<VmmMigrationHeader>(), 8);

/// Status of a migration session (`SYS_VMM_MIG_STATUS`, 621).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VmmMigrationStatus {
    pub abi_version: u32,
    pub direction: u32,
    pub phase: u32,
    pub flags: u32,
    pub session_id: u64,
    pub total_bytes: u64,
    pub transferred_bytes: u64,
    pub checksum: u32,
    pub reserved: u32,
}

static_assertions::assert_eq_size!(VmmMigrationStatus, [u8; 48]);
static_assertions::const_assert_eq!(core::mem::align_of::<VmmMigrationStatus>(), 8);

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::size_of;

    #[test]
    fn struct_sizes_are_stable() {
        assert_eq!(size_of::<VmmRegs>(), 184);
        assert_eq!(size_of::<VmmInfo>(), 96);
        assert_eq!(size_of::<VmmExitEvent>(), 48);
        assert_eq!(size_of::<VmmWorldEntry>(), 72);
        assert_eq!(size_of::<VmmWorldStats>(), 96);
        assert_eq!(size_of::<VmmImageInfo>(), 40);
        assert_eq!(size_of::<VmmLinuxRequest>(), 56);
        assert_eq!(size_of::<VmmLinuxInfo>(), 88);
        assert_eq!(size_of::<VmmVcpuInfo>(), 32);
        assert_eq!(size_of::<VmmCpuidPolicy>(), 56);
        assert_eq!(size_of::<VmmIommuMap>(), 40);
        assert_eq!(size_of::<VmmSnapshotInfo>(), 40);
        assert_eq!(size_of::<VmmApicvInfo>(), 24);
        assert_eq!(size_of::<VmmIommuPassthrough>(), 24);
        assert_eq!(size_of::<VmmMigrationCtl>(), 16);
        assert_eq!(size_of::<VmmMigrationHeader>(), 32);
        assert_eq!(size_of::<VmmMigrationStatus>(), 48);
        assert_eq!(size_of::<VmmDisplayRect>(), 16);
        assert_eq!(size_of::<VmmDisplayInfo>(), 300);
        assert_eq!(size_of::<VmmDisplayReadRequest>(), 32);
        assert_eq!(size_of::<VmmDisplayInputEvent>(), 16);
        assert_eq!(core::mem::align_of::<VmmDisplayInputEvent>(), 4);
    }

    #[test]
    fn world_entry_name_is_bounded() {
        let mut entry = VmmWorldEntry {
            name_len: (VMM_NAME_MAX + 8) as u32,
            ..VmmWorldEntry::default()
        };
        entry.name = [0xAB; VMM_NAME_MAX];
        assert_eq!(entry.name_slice().len(), VMM_NAME_MAX);
    }

    #[test]
    fn boot_handoff_version_and_module_bound_are_stable() {
        assert_eq!(VMM_ABI_VERSION, 9);
        assert_eq!(VMM_MODULE_MAX_BYTES, 16 * 1024 * 1024);
        assert_eq!(VMM_SNAPSHOT_MAX_BYTES, 16 * 1024 * 1024);
        assert_eq!(VMM_SNAPSHOT_FORMAT_VERSION, 8);
        assert_eq!(VMM_MIGRATION_VERSION, 1);
    }

    #[test]
    fn display_flags_stay_backward_compatible() {
        assert_eq!(VMM_DISPLAY_ABI_VERSION, 1);
        assert_eq!(VMM_DISPLAY_FLAG_CURSOR, 1 << 0);
        assert_eq!(VMM_DISPLAY_FLAG_FULL, 1 << 1);
        assert_eq!(VMM_DISPLAY_FLAG_ABSOLUTE, 1 << 2);
    }

    #[test]
    fn chunked_disk_bound_is_larger_and_sector_aligned() {
        assert!(VMM_DISK_MAX_CHUNKED_BYTES > VMM_DISK_MAX_BYTES);
        assert_eq!(VMM_DISK_MAX_CHUNKED_BYTES % VMM_DISK_SECTOR_SIZE, 0);
        assert!(VMM_DISK_MAX_CHUNKED_BYTES >= 256 * 1024 * 1024);
    }
}
