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

//! ABI data structures shared between kernel and userspace.
//!
//! These types define the wire format for syscalls, IPC messages, and
//! file system operations. Both kernel and userspace must agree on the
//! exact memory layout (size, alignment, field ordering).

use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout};

// ── IPC Message Constants ───────────────────────────────────────────────────

/// Total size of an IPC message in bytes (including header and payload).
///
/// 1 KiB: a compromise between the original 256-byte message (which capped
/// stream reads at 232 bytes and forced ~71 round trips for a 16 KiB read)
/// and a 4 KiB message (which would quadruple every port queue and every
/// on-stack message).  The payload is large enough for a full TCP segment
/// chunk without turning the IPC layer into a bulk transport.
pub const IPC_MESSAGE_SIZE: usize = 1024;

/// Alignment requirement for IPC messages (64-byte aligned for cache line).
pub const IPC_MESSAGE_ALIGN: usize = 64;

/// Size of the IPC message header (sender + msg_type + flags).
pub const IPC_MESSAGE_HEADER_SIZE: usize = 16;

/// Maximum payload size in an IPC message (1024 - 16 = 1008 bytes).
pub const IPC_PAYLOAD_CAPACITY: usize = IPC_MESSAGE_SIZE - IPC_MESSAGE_HEADER_SIZE;

// ── IPC File Flags ──────────────────────────────────────────────────────────

/// Directory entry flag: this entry is a directory.
pub const IPC_FILE_FLAG_DIRECTORY: u32 = 1 << 0;

/// Directory entry flag: this entry is a device file.
pub const IPC_FILE_FLAG_DEVICE: u32 = 1 << 1;

/// Directory entry flag: this entry is a pipe.
pub const IPC_FILE_FLAG_PIPE: u32 = 1 << 2;

/// Directory entry flag: file is opened in append mode.
pub const IPC_FILE_FLAG_APPEND: u32 = 1 << 3;

/// Directory entry flag: supports chunked reads.
pub const IPC_FILE_FLAG_CHUNK_READ: u32 = 1 << 4;

/// Directory entry flag: supports chunked writes.
pub const IPC_FILE_FLAG_CHUNK_WRITE: u32 = 1 << 5;

// ── Silo grants ─────────────────────────────────────────────────────────────

/// `SiloGrantDesc.kind`: grant access to a namespace path subtree.
pub const SILO_GRANT_PATH: u32 = 1;
/// `SiloGrantDesc.kind`: grant access to an interrupt line.
pub const SILO_GRANT_IRQ: u32 = 2;
/// `SiloGrantDesc.kind`: grant access to a PCI function.
pub const SILO_GRANT_PCI: u32 = 3;
/// `SiloGrantDesc.kind`: grant a DMA byte budget.
pub const SILO_GRANT_DMA: u32 = 4;
/// `SiloGrantDesc.access`: write access is allowed (PATH only).
pub const SILO_GRANT_ACCESS_WRITE: u32 = 1;

/// One grant descriptor passed to `SYS_SILO_GRANT`.
///
/// - PATH: `id` = user pointer to UTF-8 path, `len` = byte length,
///   `access & SILO_GRANT_ACCESS_WRITE` = write allowed.
/// - IRQ: `id` = interrupt line.
/// - PCI: `id = (bus << 16) | (device << 8) | function`.
/// - DMA: `id` = byte budget, `len` = 0.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct SiloGrantDesc {
    /// Grant kind (`SILO_GRANT_*`).
    pub kind: u32,
    /// Access flags (`SILO_GRANT_ACCESS_*`).
    pub access: u32,
    /// Kind-specific identifier.
    pub id: u64,
    /// Kind-specific length (PATH byte length).
    pub len: u64,
    /// Reserved, must be zero.
    pub _reserved: u64,
}

/// Launch arguments configured on a silo before `SYS_SILO_START`.
///
/// Passed to `SYS_SILO_SET_LAUNCH` (815). Each pointer refers to a flat
/// byte buffer of NUL-terminated strings (`argv_ptr` is the argv array,
/// `env_ptr` is the `KEY=VALUE` environment); `cwd_ptr` is an optional
/// NUL-terminated working directory. Lengths are byte lengths in the calling
/// process's address space. All fields are little-endian `u64`s, `repr(C)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, FromBytes, IntoBytes, Immutable)]
#[repr(C)]
pub struct SiloLaunch {
    /// Pointer to NUL-separated argv strings.
    pub argv_ptr: u64,
    /// Byte length of the argv buffer (0 = use the default task name).
    pub argv_len: u64,
    /// Pointer to NUL-separated `KEY=VALUE` environment strings.
    pub env_ptr: u64,
    /// Byte length of the environment buffer (0 = empty).
    pub env_len: u64,
    /// Optional pointer to a NUL-terminated working directory.
    pub cwd_ptr: u64,
    /// Byte length of the working directory (including NUL).
    pub cwd_len: u64,
    /// Optional pointer to a NUL-terminated container rootfs host path.
    /// When set, the silo's tasks see this directory as `/`.
    pub root_ptr: u64,
    /// Byte length of the rootfs path (including NUL).
    pub root_len: u64,
    /// Optional pointer to a NUL-terminated UTS nodename.
    pub hostname_ptr: u64,
    /// Byte length of the hostname (including NUL).
    pub hostname_len: u64,
    /// Optional pointer to a NUL-terminated UTS domainname.
    pub domainname_ptr: u64,
    /// Byte length of the domainname (including NUL).
    pub domainname_len: u64,
    /// User id applied to the launched task.
    pub uid: u64,
    /// Group id applied to the launched task.
    pub gid: u64,
    /// Pointer to an array of `SiloMountDesc` (0 = none).
    pub mounts_ptr: u64,
    /// Number of mount descriptors in the array.
    pub mounts_count: u64,
    /// Rootfs flags; bit 0 marks the silo rootfs read-only.
    pub root_flags: u64,
    /// Namespace flags (`NS_FLAG_*`): PID, UTS, mount, IPC, network, user,
    /// cgroup and time markers.
    pub namespace_flags: u64,
    /// Default seccomp action when no rule matches (`SECCOMP_ACTION_*`).
    pub seccomp_default: u64,
    /// Pointer to an array of `SiloSeccompRule` (0 = none).
    pub seccomp_rules_ptr: u64,
    /// Number of seccomp rules in the array.
    pub seccomp_rules_count: u64,
    /// Time namespace CLOCK_MONOTONIC offset in nanoseconds (two's-complement i64).
    pub time_monotonic_offset_ns: u64,
    /// Time namespace CLOCK_BOOTTIME offset in nanoseconds (two's-complement i64).
    pub time_boottime_offset_ns: u64,
    /// Pointer to an array of `SiloIdMap` for uid mappings (0 = none).
    pub uid_map_ptr: u64,
    /// Number of uid mapping descriptors in the array.
    pub uid_map_count: u64,
    /// Pointer to an array of `SiloIdMap` for gid mappings (0 = none).
    pub gid_map_ptr: u64,
    /// Number of gid mapping descriptors in the array.
    pub gid_map_count: u64,
    /// Optional NUL-terminated OCI `linux.cgroupsPath` string.
    pub cgroups_path_ptr: u64,
    /// Byte length of the cgroups path (including NUL).
    pub cgroups_path_len: u64,
}

/// One OCI user-namespace id mapping `{containerID, hostID, size}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, FromBytes, IntoBytes, Immutable)]
#[repr(C)]
pub struct SiloIdMap {
    pub container_id: u32,
    pub host_id: u32,
    pub size: u32,
    pub _reserved: u32,
}

impl SiloIdMap {
    pub const SIZE: usize = core::mem::size_of::<Self>();
}

/// One seccomp syscall rule: `nr` with action (`SECCOMP_ACTION_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, FromBytes, IntoBytes, Immutable)]
#[repr(C)]
pub struct SiloSeccompRule {
    pub nr: u32,
    pub action: u32,
}
impl SiloSeccompRule {
    pub const SIZE: usize = core::mem::size_of::<Self>();
    /// Allow the syscall.
    pub const ACTION_ALLOW: u32 = 0;
    /// Refuse the syscall with `EPERM`.
    pub const ACTION_ERRNO: u32 = 1;
    /// Kill the task on the syscall (`SIGSYS`).
    pub const ACTION_KILL: u32 = 2;
}

/// One bind mount requested for a silo through `SYS_SILO_SET_LAUNCH`.
///
/// Both paths are NUL-terminated strings in the caller's address space;
/// lengths include the NUL. `flags` bit 0 marks the mount read-only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, FromBytes, IntoBytes, Immutable)]
#[repr(C)]
pub struct SiloMountDesc {
    pub dest_ptr: u64,
    pub dest_len: u64,
    pub src_ptr: u64,
    pub src_len: u64,
    pub flags: u64,
}

impl SiloLaunch {
    /// `namespace_flags` bit: allocate per-silo local PIDs starting at 1.
    pub const NS_FLAG_PID: u64 = 1 << 0;
    /// `namespace_flags` bit: per-silo UTS nodename/domainname.
    pub const NS_FLAG_UTS: u64 = 1 << 1;
    /// `namespace_flags` bit: per-silo rootfs/bind-mount view.
    pub const NS_FLAG_MOUNT: u64 = 1 << 2;
    /// `namespace_flags` bit: per-silo IPC namespace path table.
    pub const NS_FLAG_IPC: u64 = 1 << 3;
    /// `namespace_flags` bit: per-silo network namespace (`/net` backend).
    pub const NS_FLAG_NET: u64 = 1 << 4;
    /// `namespace_flags` bit: per-silo user namespace (uid/gid maps).
    pub const NS_FLAG_USER: u64 = 1 << 5;
    /// `namespace_flags` bit: per-silo cgroup namespace view (`/sys/fs/cgroup`).
    pub const NS_FLAG_CGROUP: u64 = 1 << 6;
    /// `namespace_flags` bit: per-silo time namespace clock offsets.
    pub const NS_FLAG_TIME: u64 = 1 << 7;
    /// All known `namespace_flags` bits.
    pub const NS_FLAG_ALL: u64 = Self::NS_FLAG_PID
        | Self::NS_FLAG_UTS
        | Self::NS_FLAG_MOUNT
        | Self::NS_FLAG_IPC
        | Self::NS_FLAG_NET
        | Self::NS_FLAG_USER
        | Self::NS_FLAG_CGROUP
        | Self::NS_FLAG_TIME;

    /// Map an OCI runtime-spec namespace type to its `namespace_flags` bit.
    pub fn namespace_flag_for_oci(name: &str) -> Option<u64> {
        match name {
            "pid" => Some(Self::NS_FLAG_PID),
            "uts" => Some(Self::NS_FLAG_UTS),
            "mount" => Some(Self::NS_FLAG_MOUNT),
            "ipc" => Some(Self::NS_FLAG_IPC),
            "network" => Some(Self::NS_FLAG_NET),
            "user" => Some(Self::NS_FLAG_USER),
            "cgroup" => Some(Self::NS_FLAG_CGROUP),
            "time" => Some(Self::NS_FLAG_TIME),
            _ => None,
        }
    }
}

impl SiloMountDesc {
    /// Size of one mount descriptor.
    pub const SIZE: usize = core::mem::size_of::<Self>();
    /// `flags` bit: writes under this mount are refused.
    pub const FLAG_READ_ONLY: u64 = 1;
    /// `flags` bit: create a private memory-backed tmpfs for the mount.
    pub const FLAG_TMPFS: u64 = 1 << 1;
}

impl SiloLaunch {
    /// Size of the wire structure.
    pub const SIZE: usize = core::mem::size_of::<Self>();
}

// ── SiloMode ────────────────────────────────────────────────────────────────

/// 9-bit octal silo permission mode (3 control + 3 hardware + 3 registry).
///
/// Shared ABI type used by both kernel and userspace init.
/// The kernel's richer `OctalMode` (with typed bitflag fields)
/// is built from this via `OctalMode::from_octal(val.0)`.
///
/// Bit layout: `[control:3][hardware:3][registry:3]` (LSB = registry).
///
/// Example: `0o777` = full permissions in all groups.
#[derive(Debug, Clone, Copy, PartialEq, Eq, FromBytes, IntoBytes, Immutable)]
#[repr(transparent)]
pub struct SiloMode(pub u16);

impl SiloMode {
    /// Return true if `self` bits are a subset of `other`'s bits
    /// (i.e. `self` does not request any permission `other` lacks).
    pub const fn is_subset_of(&self, other: &SiloMode) -> bool {
        let (s_c, s_h, s_r) = ((self.0 >> 6) & 0o7, (self.0 >> 3) & 0o7, self.0 & 0o7);
        let (o_c, o_h, o_r) = ((other.0 >> 6) & 0o7, (other.0 >> 3) & 0o7, other.0 & 0o7);
        (s_c & !o_c) == 0 && (s_h & !o_h) == 0 && (s_r & !o_r) == 0
    }
}

// ── TimeSpec ───────────────── saturating multiplication─────────────────────

/// POSIX-style timestamp: seconds + nanoseconds.
///
/// Used for `SYS_CLOCK_GETTIME`, `SYS_NANOSLEEP`, and file timestamps.
#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, Immutable)]
#[repr(C)]
pub struct TimeSpec {
    /// Seconds since Unix epoch (or relative time for sleep).
    pub tv_sec: i64,
    /// Nanoseconds (0..999_999_999).
    pub tv_nsec: i64,
}

impl TimeSpec {
    /// Return a zero-initialized timestamp.
    pub const fn zero() -> Self {
        Self {
            tv_sec: 0,
            tv_nsec: 0,
        }
    }

    /// Convert the timestamp to nanoseconds with saturating arithmetic.
    ///
    /// A timestamp with any negative component is invalid as a duration
    /// and yields `0`: components previously cast individually into `u64`,
    /// so a userspace-supplied negative `nanosleep` wrapped into a
    /// near-infinite sleep. Callers that must reject invalid durations
    /// should use [`TimeSpec::checked_to_nanos`] instead.
    pub fn to_nanos(&self) -> u64 {
        if self.tv_sec < 0 || self.tv_nsec < 0 {
            return 0;
        }
        let secs = self.tv_sec as u64;
        let nsecs = self.tv_nsec as u64;
        secs.saturating_mul(1_000_000_000).saturating_add(nsecs)
    }

    /// Convert to nanoseconds, returning `None` when any component is
    /// negative (instead of silently clamping like [`TimeSpec::to_nanos`]).
    /// Use this in paths that must surface `EINVAL` on invalid input.
    pub fn checked_to_nanos(&self) -> Option<u64> {
        if self.tv_sec < 0 || self.tv_nsec < 0 {
            return None;
        }
        Some(self.to_nanos())
    }

    /// Build a timestamp from a nanoseconds value.
    pub fn from_nanos(nanos: u64) -> Self {
        Self {
            tv_sec: (nanos / 1_000_000_000) as i64,
            tv_nsec: (nanos % 1_000_000_000) as i64,
        }
    }
}

// ── Wait sources (SYS_HANDLE_WAIT_MANY) ─────────────────────────────────────

/// `WaitSource.kind`: `id` is a capability handle.
pub const WAIT_SOURCE_HANDLE: u32 = 0;
/// `WaitSource.kind`: `id` is a file descriptor (ports use handles, pipes fds).
pub const WAIT_SOURCE_FD: u32 = 1;

/// `WaitSource.events` / `revents`: readable (bit 0).
pub const WAIT_EVENT_READABLE: u32 = 1 << 0;
/// `WaitSource.events` / `revents`: writable (bit 1).
pub const WAIT_EVENT_WRITABLE: u32 = 1 << 1;
/// `WaitSource.events` / `revents`: peer hung up / handle no longer resolvable
/// (bit 2). A port whose owner died is reported as hangup instead of failing
/// the whole wait, so a server can drop the peer without polling.
pub const WAIT_EVENT_HANGUP: u32 = 1 << 2;

/// One entry of the `SYS_HANDLE_WAIT_MANY` list.
///
/// `waiter` fills `kind`, `events` and `id`; the kernel writes `revents` back
/// for the ready entry it reports. Layout: 24 bytes, no padding.
#[derive(Debug, Clone, Copy, Default, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub struct WaitSource {
    /// `WAIT_SOURCE_HANDLE` or `WAIT_SOURCE_FD`.
    pub kind: u32,
    /// Requested `WAIT_EVENT_*` bits.
    pub events: u32,
    /// Handle or file descriptor, depending on `kind`.
    pub id: u64,
    /// Returned `WAIT_EVENT_*` bits (written by the kernel).
    pub revents: u64,
}

// ── Stat (legacy, kept for compat) ─────────────────────────────────────────

/// Legacy stat structure (120 bytes). Prefer [`FileStat`] for new code.
#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, Immutable)]
#[repr(C)]
pub struct Stat {
    pub st_dev: u64,
    pub st_ino: u64,
    pub st_nlink: u64,
    pub st_mode: u32,
    pub st_uid: u32,
    pub st_gid: u32,
    pub _padding0: u32,
    pub st_rdev: u64,
    pub st_size: u64,
    pub st_blksize: u64,
    pub st_blocks: u64,
    pub st_atime: TimeSpec,
    pub st_mtime: TimeSpec,
    pub st_ctime: TimeSpec,
}

// ── StatVfs ────────────────────────────────────────────────────────────────

/// Filesystem statistics (for `SYS_STAT` on directories).
///
/// Similar to Linux `struct statfs`.
#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, Immutable)]
#[repr(C)]
pub struct StatVfs {
    /// Preferred file system block size.
    pub f_bsize: u64,
    /// File system fragment size.
    pub f_frsize: u64,
    /// Total data blocks in the file system.
    pub f_blocks: u64,
    /// Free blocks available to unprivileged users.
    pub f_bfree: u64,
    /// Free blocks available to unprivileged users.
    pub f_bavail: u64,
    /// Total file nodes (inodes).
    pub f_files: u64,
    /// Free file nodes.
    pub f_ffree: u64,
    /// Free file nodes available to unprivileged users.
    pub f_favail: u64,
    /// File system ID.
    pub f_fsid: u64,
    /// File system flags (read-only, etc.).
    pub f_flag: u64,
    /// Maximum filename length.
    pub f_namemax: u64,
}

// ── Map (mmap) ─────────────────────────────────────────────────────────────

/// Memory mapping descriptor for `SYS_MMAP`.
///
/// Describes a region of virtual memory mapped into a process.
#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, Immutable)]
#[repr(C)]
pub struct Map {
    /// Offset into the backing file (must be page-aligned).
    pub offset: usize,
    /// Size of the mapping in bytes.
    pub size: usize,
    /// Protection flags (`PROT_READ`, `PROT_WRITE`, `PROT_EXEC`).
    pub flags: u32,
    pub _reserved: u32,
    /// Virtual address of the mapping.
    pub addr: usize,
}

// ── HandleInfo ──────────────────────────────────────────────────────────────

/// Information about a capability handle (returned by `SYS_HANDLE_INFO`).
#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, Immutable)]
#[repr(C)]
pub struct HandleInfo {
    /// Resource type (file, memory, IPC, etc.).
    pub resource_type: u32,
    /// Permission bits (read, write, execute, grant, revoke).
    pub permissions: u32,
    /// Underlying resource identifier (fd, memory region ID, etc.).
    pub resource: u64,
}

// ── MemoryRegionInfo ────────────────────────────────────────────────────────

/// Information about an exported memory region (returned by `SYS_MEM_REGION_INFO`).
#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, Immutable)]
#[repr(C)]
pub struct MemoryRegionInfo {
    /// Total size of the region in bytes.
    pub size: u64,
    /// Page size used for mapping.
    pub page_size: u64,
    /// Region flags (read, write, execute).
    pub flags: u32,
    pub _reserved: u32,
}

// ── AsyncRingLayout ─────────────────────────────────────────────────────────

/// Layout descriptor for async I/O ring buffers.
///
/// Describes the submission and completion queue regions within
/// a shared memory page used by the async I/O subsystem.
#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub struct AsyncRingLayout {
    /// Physical address of the submission queue base.
    pub sq_base: u64,
    /// Physical address of the completion queue base.
    pub cq_base: u64,
    /// Size of the submission queue in bytes.
    pub sq_size: u64,
    /// Size of the completion queue in bytes.
    pub cq_size: u64,
    /// Number of entries in each queue.
    pub entries: u32,
    pub _reserved: u32,
}

// ── PCI ─────────────────────────────────────────────────────────────────────

/// PCI match flag: match by vendor ID.
pub const PCI_MATCH_VENDOR_ID: u32 = 1 << 0;

/// PCI match flag: match by device ID.
pub const PCI_MATCH_DEVICE_ID: u32 = 1 << 1;

/// PCI match flag: match by class code.
pub const PCI_MATCH_CLASS_CODE: u32 = 1 << 2;

/// PCI match flag: match by subclass.
pub const PCI_MATCH_SUBCLASS: u32 = 1 << 3;

/// PCI match flag: match by programming interface.
pub const PCI_MATCH_PROG_IF: u32 = 1 << 4;

/// PCI device address (bus/device/function).
#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, Immutable)]
#[repr(C, align(4))]
pub struct PciAddress {
    /// PCI bus number (0-255).
    pub bus: u8,
    /// PCI device number (0-31).
    pub device: u8,
    /// PCI function number (0-7).
    pub function: u8,
    pub _reserved: u8,
}

/// PCI device search criteria for `SYS_PCI_ENUM`.
///
/// Set `match_flags` to indicate which fields to match. Fields not
/// flagged are ignored.
#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, Immutable)]
#[repr(C)]
pub struct PciProbeCriteria {
    /// Bitmask of fields to match (see `PCI_MATCH_*` constants).
    pub match_flags: u32,
    /// Vendor ID to match (if `PCI_MATCH_VENDOR_ID` is set).
    pub vendor_id: u16,
    /// Device ID to match (if `PCI_MATCH_DEVICE_ID` is set).
    pub device_id: u16,
    /// Class code to match (if `PCI_MATCH_CLASS_CODE` is set).
    pub class_code: u8,
    /// Subclass to match (if `PCI_MATCH_SUBCLASS` is set).
    pub subclass: u8,
    /// Programming interface to match (if `PCI_MATCH_PROG_IF` is set).
    pub prog_if: u8,
    pub _reserved: u8,
}

/// PCI device information returned by `SYS_PCI_ENUM`.
#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, Immutable)]
#[repr(C)]
pub struct PciDeviceInfo {
    /// PCI bus/device/function address.
    pub address: PciAddress,
    /// Vendor ID (e.g., 0x8086 for Intel).
    pub vendor_id: u16,
    /// Device ID (e.g., 0x100E for Intel E1000).
    pub device_id: u16,
    /// PCI class code (e.g., 0x02 for network controller).
    pub class_code: u8,
    /// PCI subclass (e.g., 0x00 for Ethernet controller).
    pub subclass: u8,
    /// Programming interface (e.g., 0x00 for E1000).
    pub prog_if: u8,
    /// PCI revision ID.
    pub revision: u8,
    /// Header type (0 = standard, 1 = PCI-to-PCI bridge).
    pub header_type: u8,
    /// Interrupt line (IRQ number, 0 = none).
    pub interrupt_line: u8,
    /// Interrupt pin (A=1, B=2, C=3, D=4, 0 = none).
    pub interrupt_pin: u8,
    pub _reserved: u8,
}

// ── FileStat ────────────────────────────────────────────────────────────────

/// File status information (returned by `SYS_FSTAT`, `SYS_STAT`, `SYS_FSTATAT`).
///
/// Equivalent to POSIX `struct stat` with 64-bit fields.
#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, Immutable)]
#[repr(C)]
pub struct FileStat {
    /// Device ID containing this file.
    pub st_dev: u64,
    /// Inode number.
    pub st_ino: u64,
    /// File type and permissions (see `DT_*` and `0o7777` masks).
    pub st_mode: u32,
    /// Number of hard links.
    pub st_nlink: u32,
    /// Owner user ID.
    pub st_uid: u32,
    /// Owner group ID.
    pub st_gid: u32,
    /// Device ID (for special files).
    pub st_rdev: u64,
    /// Total size in bytes.
    pub st_size: u64,
    /// Preferred block size for I/O.
    pub st_blksize: u64,
    /// Number of 512-byte blocks allocated.
    pub st_blocks: u64,
    /// Last access time.
    pub st_atime: TimeSpec,
    /// Last modification time.
    pub st_mtime: TimeSpec,
    /// Last status change time.
    pub st_ctime: TimeSpec,
}

impl FileStat {
    /// Return a fully zeroed `FileStat`.
    pub const fn zeroed() -> Self {
        FileStat {
            st_dev: 0,
            st_ino: 0,
            st_mode: 0,
            st_nlink: 0,
            st_uid: 0,
            st_gid: 0,
            st_rdev: 0,
            st_size: 0,
            st_blksize: 0,
            st_blocks: 0,
            st_atime: TimeSpec::zero(),
            st_mtime: TimeSpec::zero(),
            st_ctime: TimeSpec::zero(),
        }
    }

    /// Return true when the mode encodes a directory.
    pub fn is_dir(&self) -> bool {
        (self.st_mode & 0o170000) == 0o040000
    }

    /// Return true when the mode encodes a regular file.
    pub fn is_file(&self) -> bool {
        (self.st_mode & 0o170000) == 0o100000
    }
}

// ── IpcMessage ─────────────────────────────────────────────────────────────

/// Fixed-size IPC message (1 KiB, 64-byte aligned).
///
/// Used by IPC ports, channels, and the transport layer.
/// The header occupies 16 bytes; the payload is 1008 bytes.
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable)]
#[repr(C, align(64))]
pub struct IpcMessage {
    /// PID/TID of the sending process.
    pub sender: u64,
    /// Message type identifier (protocol-specific).
    pub msg_type: u32,
    /// Message flags (protocol-specific).
    pub flags: u32,
    /// Payload data (up to 1008 bytes).
    pub payload: [u8; IPC_PAYLOAD_CAPACITY],
}

impl IpcMessage {
    /// Total wire size of the message (including header).
    pub const WIRE_SIZE: usize = IPC_MESSAGE_SIZE;
    /// Alignment requirement.
    pub const ALIGN: usize = IPC_MESSAGE_ALIGN;
    /// Maximum payload bytes.
    pub const PAYLOAD_CAPACITY: usize = IPC_PAYLOAD_CAPACITY;

    /// Message type used by scheme servers for every reply
    /// (success or errno-style status).
    pub const REPLY_MSG_TYPE: u32 = 0x80;

    /// Usable payload capacity for `OPEN` inline path (240 - 6 bytes overhead).
    pub const OPEN_INLINE_CAPACITY: usize = IPC_PAYLOAD_CAPACITY - 6;
    /// Usable payload capacity for `UNLINK` inline path (240 - 2 bytes overhead).
    pub const UNLINK_INLINE_CAPACITY: usize = IPC_PAYLOAD_CAPACITY - 2;
    /// Usable payload capacity for `READ` inline path (240 - 8 bytes overhead).
    pub const READ_INLINE_CAPACITY: usize = IPC_PAYLOAD_CAPACITY - 8;
    /// Usable payload capacity for `WRITE` inline path (240 - 18 bytes overhead).
    pub const WRITE_INLINE_CAPACITY: usize = IPC_PAYLOAD_CAPACITY - 18;

    /// Create an empty IPC message for `msg_type`.
    pub const fn new(msg_type: u32) -> Self {
        IpcMessage {
            sender: 0,
            msg_type,
            flags: 0,
            payload: [0u8; IPC_PAYLOAD_CAPACITY],
        }
    }

    /// Build a standard error reply carrying a status code in payload.
    ///
    /// The `msg_type` is set to `0x80` (error reply marker).
    /// The payload contains the error code as a little-endian `i32`.
    pub fn error_reply(sender: u64, status: i32) -> Self {
        let mut msg = IpcMessage::new(0x80);
        msg.sender = sender;
        msg.payload[0..4].copy_from_slice(&(status as u32).to_le_bytes());
        msg
    }

    /// Build a reply with `msg_type = 0x80` and a `u32` errno-style status
    /// (`0` = success) in `payload[0..4]`.
    ///
    /// Single source of truth for scheme servers, replacing per-server
    /// `ok_reply`/`err_reply` duplicates.
    pub fn status_reply(sender: u64, status: u32) -> Self {
        let mut msg = IpcMessage::new(Self::REPLY_MSG_TYPE);
        msg.sender = sender;
        msg.payload[0..4].copy_from_slice(&status.to_le_bytes());
        msg
    }
}

impl core::fmt::Debug for IpcMessage {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("IpcMessage")
            .field("sender", &self.sender)
            .field("msg_type", &format_args!("0x{:02x}", self.msg_type))
            .field("flags", &self.flags)
            .finish()
    }
}

// ── Seek constants ──────────────────────────────────────────────────────────

/// Seek relative to the beginning of the file.
pub const SEEK_SET: usize = 0;

/// Seek relative to the current file position.
pub const SEEK_CUR: usize = 1;

/// Seek relative to the end of the file.
pub const SEEK_END: usize = 2;

// ── File type constants ─────────────────────────────────────────────────────

/// Unknown file type.
pub const DT_UNKNOWN: u8 = 0;

/// FIFO (named pipe).
pub const DT_FIFO: u8 = 1;

/// Character device.
pub const DT_CHR: u8 = 2;

/// Directory.
pub const DT_DIR: u8 = 4;

/// Block device.
pub const DT_BLK: u8 = 6;

/// Regular file.
pub const DT_REG: u8 = 8;

/// Symbolic link.
pub const DT_LNK: u8 = 10;

/// Unix domain socket.
pub const DT_SOCK: u8 = 12;

// ── DirentHeader ────────────────────────────────────────────────────────────

/// Fixed-size header for each directory entry in the `SYS_GETDENTS` wire format.
///
/// Wire layout per entry: `DirentHeader` (12 bytes) followed by `name_len`
/// bytes of filename data and a trailing NUL byte.
///
/// Total entry size = 12 + name_len + 1 bytes.
#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, Immutable)]
#[repr(C, packed)]
pub struct DirentHeader {
    /// Inode number of the entry.
    pub ino: u64,
    /// File type (see `DT_*` constants).
    pub file_type: u8,
    /// Length of the filename in bytes (excluding NUL).
    pub name_len: u16,
    pub _padding: u8,
}

impl DirentHeader {
    /// Size of the fixed header portion (12 bytes).
    pub const SIZE: usize = 12; // 8 + 1 + 2 + 1

    /// Return the total packed entry size (header + name + trailing NUL).
    pub const fn entry_size(&self) -> usize {
        Self::SIZE + self.name_len as usize + 1
    }
}

// ── SiloConfig ──────────────────────────────────────────────────────────────

/// Silo configuration block passed from init to `SYS_SILO_CREATE`.
///
/// Defines resource limits, capabilities, and scheduling parameters
/// for a new silo (process isolation container).
///
/// Layout must match the kernel's definition (ABI contract).
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct SiloConfig {
    /// Minimum memory reservation in bytes.
    pub mem_min: u64,
    /// Maximum memory limit in bytes (0 = unlimited).
    pub mem_max: u64,
    /// CPU scheduling weight (relative priority).
    pub cpu_shares: u32,
    /// CPU time quota per period in microseconds (0 = unlimited).
    pub cpu_quota_us: u64,
    /// CPU scheduling period in microseconds.
    pub cpu_period_us: u64,
    /// CPU affinity bitmask (0 = any CPU).
    pub cpu_affinity_mask: u64,
    /// Maximum number of threads/tasks in the silo.
    pub max_tasks: u32,
    /// Read bandwidth limit in bytes/sec (0 = unlimited).
    pub io_bw_read: u64,
    /// Write bandwidth limit in bytes/sec (0 = unlimited).
    pub io_bw_write: u64,
    /// Pointer to the initial capability list.
    pub caps_ptr: u64,
    /// Length of the capability list, in entries (each entry is a u64 handle).
    pub caps_len: u64,
    /// Silo behavior flags.
    pub flags: u64,
    /// Silo ID (assigned by kernel, 0 = auto-assign).
    pub sid: u32,
    /// Octal permission mode (see `SiloMode`).
    pub mode: u16,
    /// Silo family/type identifier.
    pub family: u8,
    /// Required CPU features (bitmask from CPUID).
    pub cpu_features_required: u64,
    /// Allowed CPU features (bitmask, 0 = all allowed).
    pub cpu_features_allowed: u64,
    /// XCR0 register mask for FPU/SSE/AVX state.
    pub xcr0_mask: u64,
    /// Maximum concurrent graphics sessions (0 = no graphics).
    pub graphics_max_sessions: u16,
    /// Graphics session time-to-live in seconds.
    pub graphics_session_ttl_sec: u32,
    pub graphics_reserved: u16,
    /// Maximum number of IOMMU domains owned by this silo (0 = unlimited).
    pub dma_max_domains: u32,
    /// Maximum number of bytes mapped by this silo (0 = unlimited).
    pub dma_max_bytes: u64,
    /// Lowest IOVA the silo may use (0 = kernel default).
    pub dma_iova_base: u64,
    /// Highest IOVA the silo may use (0 = kernel default).
    pub dma_iova_limit: u64,
    /// Fault policy: 0=log, 1=notify, 2=kill owner, 3=panic.
    pub dma_fault_policy: u8,
    /// Reserved for ABI expansion.
    pub dma_reserved: [u8; 7],
}

/// Silo flag: tasks started in this silo use the Linux x86_64 syscall ABI.
///
/// Set by the OCI/bundle runtime (`SiloConfig::flags`); the kernel sets
/// `ProcessAbi::Linux` on the task before it starts executing.
pub const SILO_FLAG_LINUX_ABI: u64 = 1 << 5;

impl SiloConfig {
    /// Return a zero-initialized silo configuration.
    pub const fn zero() -> Self {
        Self {
            mem_min: 0,
            mem_max: 0,
            cpu_shares: 0,
            cpu_quota_us: 0,
            cpu_period_us: 0,
            cpu_affinity_mask: 0,
            max_tasks: 0,
            io_bw_read: 0,
            io_bw_write: 0,
            caps_ptr: 0,
            caps_len: 0,
            flags: 0,
            sid: 0,
            mode: 0,
            family: 0,
            cpu_features_required: 0,
            cpu_features_allowed: u64::MAX,
            xcr0_mask: 0,
            graphics_max_sessions: 0,
            graphics_session_ttl_sec: 0,
            graphics_reserved: 0,
            dma_max_domains: 0,
            dma_max_bytes: 0,
            dma_iova_base: 0,
            dma_iova_limit: 0,
            dma_fault_policy: 0,
            dma_reserved: [0; 7],
        }
    }
}

// ── Static assertions ──────────────────────────────────────────────────────

/// Scheduling statistics returned by `SYS_SCHED_INFO` for the calling task.
///
/// `policy` uses the `SCHED_POLICY_*` values from [`crate::syscall`], and
/// `priority` is the class-specific priority (Nice for Fair, 0..=99 for RT).
///
/// `run_time_ns` is sampled from the scheduler tick counter, so its
/// resolution is one tick (`1e9 / TIMER_HZ` ns).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct SchedInfo {
    /// Current policy (`SCHED_POLICY_*`).
    pub policy: u32,
    /// Task state (0 = ready, 1 = running, 2 = blocked, 3 = dead).
    pub state: u32,
    /// Class-specific priority (sign-extended i32).
    pub priority: i32,
    /// Status flags (`SCHED_INFO_FLAG_*`).
    pub flags: u32,
    /// Soft CPU affinity mask (0 = no restriction).
    pub affinity_mask: u64,
    /// Total time this task has been running, in nanoseconds.
    pub run_time_ns: u64,
    /// Total scheduler ticks charged to this task.
    pub ticks: u64,
    /// Fair-class virtual runtime.
    pub vruntime: u64,
    /// Remaining ticks in the current real-time budget period.
    pub rt_budget_remaining: u64,
    /// Number of times the real-time budget was exhausted.
    pub rt_overruns: u64,
    /// Ticks spent waiting in the Fair run queue without being picked.
    pub fair_wait_ticks: u64,
    /// Absolute wake deadline on the scheduler clock (0 = none armed).
    pub wake_deadline_ns: u64,
    /// Total time spent in the Blocked state, in nanoseconds.
    pub blocked_time_ns: u64,
    /// Derived time spent Ready-but-not-running, in nanoseconds.
    ///
    /// Computed as `now - created - run_time - blocked_time`; it includes
    /// time spent queued in a run queue and is approximate to one tick.
    pub ready_time_ns: u64,
}

/// `SchedInfo::flags`: the task exhausted its real-time budget and is
/// temporarily scheduled as Fair until the period expires.
pub const SCHED_INFO_FLAG_RT_DEGRADED: u32 = 1 << 0;

/// One kernel trace event, as returned by `SYS_TRACE_READ`.
///
/// This is the stable ABI mirror of the kernel's internal `TraceEvent`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct TraceRecord {
    /// Monotonic global sequence number (orders events across CPUs).
    pub seq: u64,
    /// Scheduler ticks at the time of the event.
    pub ticks: u64,
    /// CPU index.
    pub cpu: u16,
    /// Event kind (`TraceKind` in the kernel).
    pub kind: u16,
    /// Reserved, zero.
    pub reserved: u32,
    /// Category bitmask that produced this event.
    pub category: u64,
    /// Event-specific flags.
    pub flags: u64,
    /// Kernel task id.
    pub task_id: u64,
    /// Process id (0 = kernel task/unknown).
    pub pid: u32,
    /// Thread id (0 = unknown).
    pub tid: u32,
    /// Address-space CR3 (0 for non-memory events).
    pub cr3: u64,
    /// Instruction pointer.
    pub rip: u64,
    /// Virtual address / primary payload.
    pub vaddr: u64,
    /// First generic argument.
    pub arg0: u64,
    /// Second generic argument.
    pub arg1: u64,
}

/// Global trace statistics, written by `SYS_TRACE_CTL(TRACE_CTL_STATS)`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct TraceStats {
    /// Events successfully stored in per-CPU rings.
    pub stored: u64,
    /// Events dropped because a ring was contended.
    pub dropped: u64,
}

/// A 256-bit privilege mask passed to privilege syscalls.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PrivilegeMask {
    /// One bit per privilege, in numeric order.
    pub bits: [u64; 4],
}
/// Privilege state of a task, returned by `SYS_PRIV_QUERY`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PrivilegeStateData {
    /// Currently effective privileges.
    pub effective: [u64; 4],
    /// Privileges that may be raised into effective.
    pub permitted: [u64; 4],
    /// Privileges preserved across `exec`.
    pub inheritable: [u64; 4],
    /// Upper bound of every other set.
    pub limit: [u64; 4],
}
macro_rules! assert_abi_struct {
    ($t:ty, $size:expr, $align:expr) => {
        static_assertions::assert_eq_size!($t, [u8; $size]);
        static_assertions::const_assert_eq!(core::mem::align_of::<$t>(), $align);
    };
}

assert_abi_struct!(DirentHeader, 12, 1);
assert_abi_struct!(Stat, 120, 8);
assert_abi_struct!(StatVfs, 88, 8);
assert_abi_struct!(Map, 32, 8);
assert_abi_struct!(FileStat, 112, 8);
assert_abi_struct!(IpcMessage, IPC_MESSAGE_SIZE, IPC_MESSAGE_ALIGN);
assert_abi_struct!(SiloConfig, 176, 8);
assert_abi_struct!(SiloGrantDesc, 32, 8);
assert_abi_struct!(TimeSpec, 16, 8);
assert_abi_struct!(HandleInfo, 16, 8);
assert_abi_struct!(MemoryRegionInfo, 24, 8);
assert_abi_struct!(PciAddress, 4, 4);
assert_abi_struct!(PciProbeCriteria, 12, 4);
assert_abi_struct!(PciDeviceInfo, 16, 4);
assert_abi_struct!(SchedInfo, 96, 8);
assert_abi_struct!(TraceRecord, 96, 8);
assert_abi_struct!(TraceStats, 16, 8);
assert_abi_struct!(PrivilegeMask, 32, 8);
assert_abi_struct!(PrivilegeStateData, 128, 8);
