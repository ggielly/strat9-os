//! Silo manager (kernel-side, minimal mechanisms only)
//!
//! This module provides the core kernel structures and syscalls
//! to create and manage silos. Policy lives in userspace (silo admin).

mod memory_account;
pub(crate) use memory_account::SiloMemoryAccount;

use crate::{
    capability::{get_capability_manager, CapId, CapPermissions, Capability, ResourceType},
    hardware::storage::{ahci, virtio_block},
    ipc::port::{self, PortId},
    memory::{UserSliceRead, UserSliceWrite},
    process::{current_task_clone, task::Task, TaskId},
    sync::{FixedQueue, RwLock, SpinLock},
    syscall::error::SyscallError,
};
use alloc::{
    borrow::Cow,
    boxed::Box,
    collections::{BTreeMap, BTreeSet},
    string::{String, ToString},
    sync::Arc,
    vec::Vec,
};
use core::sync::atomic::{AtomicU64, Ordering};
use heapless::Vec as HVec;

// ============================================================================
// Public ABI structs (repr(C) for syscall boundary)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum SiloTier {
    Critical = 0,
    System = 1,
    User = 2,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct SiloId {
    pub sid: u32,
    pub tier: SiloTier,
}

impl SiloId {
    /// Creates a new instance.
    pub const fn new(sid: u32) -> Self {
        let tier = match sid {
            1..=9 => SiloTier::Critical,
            10..=999 => SiloTier::System,
            _ => SiloTier::User,
        };
        Self { sid, tier }
    }

    /// Returns this as u64.
    pub fn as_u64(&self) -> u64 {
        self.sid as u64
    }
}

#[cfg(feature = "selftest")]
pub mod silo_test;

use bitflags::bitflags;

bitflags! {
    #[repr(transparent)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct ControlMode: u8 {
        const LIST  = 0b100;
        const STOP  = 0b010;
        const SPAWN = 0b001;
    }
}

bitflags! {
    #[repr(transparent)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct HardwareMode: u8 {
        const INTERRUPT = 0b100;
        const IO        = 0b010;
        const DMA       = 0b001;
    }
}

bitflags! {
    #[repr(transparent)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct RegistryMode: u8 {
        const LOOKUP = 0b100;
        const BIND   = 0b010;
        const PROXY  = 0b001;
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OctalMode {
    pub control: ControlMode,
    pub hardware: HardwareMode,
    pub registry: RegistryMode,
}

impl OctalMode {
    /// Builds this from octal.
    pub const fn from_octal(val: u16) -> Self {
        Self {
            control: ControlMode::from_bits_truncate(((val >> 6) & 0o7) as u8),
            hardware: HardwareMode::from_bits_truncate(((val >> 3) & 0o7) as u8),
            registry: RegistryMode::from_bits_truncate((val & 0o7) as u8),
        }
    }

    /// Returns whether subset of.
    pub const fn is_subset_of(&self, other: &OctalMode) -> bool {
        (self.control.bits() & !other.control.bits() == 0)
            && (self.hardware.bits() & !other.hardware.bits() == 0)
            && (self.registry.bits() & !other.registry.bits() == 0)
    }

    /// Returns true when no permission bit is set.
    pub const fn is_empty(&self) -> bool {
        self.control.is_empty() && self.hardware.is_empty() && self.registry.is_empty()
    }

    /// Performs the pledge operation.
    pub fn pledge(&mut self, new_mode: OctalMode) -> Result<(), SyscallError> {
        if !new_mode.is_subset_of(self) {
            return Err(SyscallError::PermissionDenied); // Escalation attempt
        }
        *self = new_mode;
        Ok(())
    }
}

/// Performs the sys silo pledge operation.
pub fn sys_silo_pledge(mode_val: u64) -> Result<u64, SyscallError> {
    let new_mode = OctalMode::from_octal(mode_val as u16);
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;

    let mut mgr = SILO_MANAGER.write();
    if let Some(silo_id) = mgr.silo_for_task(task.id) {
        if let Ok(silo) = mgr.get_mut(silo_id) {
            silo.mode.pledge(new_mode)?;
            // Keep the raw ABI view in sync (snapshots and sandbox checks
            // read config.mode; kernel_pledge_silo does the same).
            silo.config.mode = (mode_val & 0o777) as u16;

            // Publish the event only after the registry guard is gone:
            // SILO_MANAGER -> SILO_EVENTS is the only allowed order and the
            // two are never held together here.
            let seq = silo.stats.record(SiloEventKind::Updated);
            drop(mgr);
            push_event(SiloEvent {
                silo_id: silo_id as u64,
                seq,
                kind: SiloEventKind::Updated,
                data0: mode_val,
                data1: 0,
                tick: crate::process::scheduler::ticks(),
            });
            return Ok(0);
        }
    }
    Err(SyscallError::BadHandle)
}

/// Performs the sys silo unveil operation.
pub fn sys_silo_unveil(
    path_ptr: u64,
    path_len: u64,
    rights_bits: u64,
) -> Result<u64, SyscallError> {
    const MAX_UNVEIL_PATH: usize = 1024;
    const MAX_UNVEIL_RULES: usize = 128;

    if path_ptr == 0 {
        return Err(SyscallError::Fault);
    }
    let len = usize::try_from(path_len).map_err(|_| SyscallError::InvalidArgument)?;
    if len == 0 || len > MAX_UNVEIL_PATH {
        return Err(SyscallError::InvalidArgument);
    }
    let user = UserSliceRead::new(path_ptr, len)?;
    let raw = user.read_to_vec();
    let path = core::str::from_utf8(&raw).map_err(|_| SyscallError::InvalidArgument)?;
    if path.is_empty() || !path.starts_with('/') || path.as_bytes().iter().any(|b| *b == 0) {
        return Err(SyscallError::InvalidArgument);
    }
    let path = normalize_unveil_path(path)?;
    let rights = UnveilRights::from_bits(rights_bits)?;

    // Encode rights in the event the same way `silo info` displays unveil
    // rules: read = 4, write = 2, execute = 1.
    let rights_enc = ((rights.read as u64) << 2) | ((rights.write as u64) << 1) | rights.execute as u64;

    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    // Collect the event data under the registry lock, publish after release:
    // SILO_MANAGER -> SILO_EVENTS is the only allowed order and the two are
    // never held together.
    let (silo_id, seq, rule_count) = {
        let mut mgr = SILO_MANAGER.write();
        let silo_id = mgr.silo_for_task(task.id).ok_or(SyscallError::BadHandle)?;
        let silo = mgr.get_mut(silo_id)?;
        // A sandbox is a one-way door: no new path grants (and no rule changes)
        // may be accepted afterwards, even from the silo itself.
        if silo.sandboxed {
            return Err(SyscallError::PermissionDenied);
        }

        if let Some(rule) = silo
            .unveil_rules
            .iter_mut()
            .find(|r| r.path.as_ref() == path.as_ref())
        {
            rule.rights = rule.rights.intersect(rights);
        } else {
            if silo.unveil_rules.len() >= MAX_UNVEIL_RULES {
                return Err(SyscallError::QueueFull);
            }
            // Pre-validated: len() < MAX_UNVEIL_RULES, push cannot fail.
            let _ = silo.unveil_rules.push(UnveilRule {
                path: Arc::from(path.as_ref()),
                rights,
            });
        }
        let seq = silo.stats.record(SiloEventKind::Updated);
        (silo_id, seq, silo.unveil_rules.len() as u64)
    };
    push_event(SiloEvent {
        silo_id: silo_id as u64,
        seq,
        kind: SiloEventKind::Updated,
        data0: rights_enc,
        data1: rule_count,
        tick: crate::process::scheduler::ticks(),
    });
    Ok(0)
}

/// Performs the sys silo enter sandbox operation.
pub fn sys_silo_enter_sandbox() -> Result<u64, SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    let mut mgr = SILO_MANAGER.write();
    let silo_id = mgr.silo_for_task(task.id).ok_or(SyscallError::BadHandle)?;
    let silo = mgr.get_mut(silo_id)?;
    if silo.sandboxed {
        return Ok(0);
    }
    silo.sandboxed = true;
    silo.mode.registry = RegistryMode::empty();
    silo.config.mode =
        ((silo.mode.control.bits() as u16) << 6) | ((silo.mode.hardware.bits() as u16) << 3);
    Ok(0)
}

/// Sets the `strate_label` of a silo identified by handle.
///
/// Requires silo-admin capability. The label must be non-empty, at most 31
/// bytes, and contain ONLY ASCII alphanumeric characters, `-`, `_`, or `.`.
pub fn sys_silo_rename(handle: u64, label_ptr: u64, label_len: u64) -> Result<u64, SyscallError> {
    // Renaming is metadata management, not spawning or stopping: LIST.
    enforce_control_for_current_task(ControlMode::LIST)?;
    require_silo_admin()?;
    const MAX_LABEL: usize = 31;
    let len = label_len as usize;
    if len == 0 || len > MAX_LABEL {
        return Err(SyscallError::InvalidArgument);
    }
    let user_slice = UserSliceRead::new(label_ptr, len)?;
    let raw = user_slice.read_to_vec();
    let label = core::str::from_utf8(&raw).map_err(|_| SyscallError::InvalidArgument)?;
    if !is_valid_label(label) {
        return Err(SyscallError::InvalidArgument);
    }
    let silo_id = resolve_silo_handle(handle, CapPermissions::read_write())?;
    let mut mgr = SILO_MANAGER.write();
    // Reject if another silo already owns this label.
    if mgr
        .silos
        .values()
        .any(|s| s.id.sid != silo_id && s.strate_label.as_deref() == Some(label))
    {
        return Err(SyscallError::AlreadyExists);
    }
    let silo = mgr.get_mut(silo_id)?;
    // Same contract as the shell rename: only quiescent silos may be renamed.
    match silo.state {
        SiloState::Stopped | SiloState::Created | SiloState::Ready | SiloState::Crashed => {}
        _ => return Err(SyscallError::InvalidArgument),
    }
    silo.strate_label = Some(Arc::from(label));
    Ok(0)
}

/// Performs the enforce silo may grant operation.
pub fn enforce_silo_may_grant() -> Result<(), SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    if is_admin_task(&task) {
        return Ok(());
    }
    let mgr = SILO_MANAGER.read();
    let Some(silo_id) = mgr.silo_for_task(task.id) else {
        return Ok(());
    };
    let silo = mgr.get(silo_id)?;
    if silo.sandboxed {
        return Err(SyscallError::PermissionDenied);
    }
    Ok(())
}

/// Normalise an unveil path: collapse duplicate slashes, reject dot
/// segments.
///
/// `.` and `..` are rejected outright rather than resolved: rule matching
/// is lexical prefix matching, so a query like `/etc/../secret` would
/// match an `/etc` rule while the backing filesystem resolves a different
/// path - a policy bypass waiting for a resolver that handles dot
/// segments.
///
/// Returns `Cow::Borrowed` when the path is already normal, so the common
/// VFS case (paths are normalised before policy checks) costs no allocation.
fn normalize_unveil_path(path: &str) -> Result<Cow<'_, str>, SyscallError> {
    if !path.starts_with('/') || path.as_bytes().contains(&0) {
        return Err(SyscallError::InvalidArgument);
    }
    if path == "/" {
        return Ok(Cow::Borrowed(path));
    }
    if !path.ends_with('/')
        && !path.contains("//")
        && path
            .split('/')
            .all(|segment| segment != "." && segment != "..")
    {
        return Ok(Cow::Borrowed(path));
    }

    let mut out = String::new();
    let mut prev_slash = false;
    let mut cur_segment = String::new();
    for ch in path.chars() {
        if ch == '/' {
            if !prev_slash {
                if cur_segment == "." || cur_segment == ".." {
                    return Err(SyscallError::InvalidArgument);
                }
                out.push('/');
                cur_segment.clear();
            }
            prev_slash = true;
            continue;
        }
        if ch == '\0' {
            return Err(SyscallError::InvalidArgument);
        }
        prev_slash = false;
        cur_segment.push(ch);
        out.push(ch);
    }
    if cur_segment == "." || cur_segment == ".." {
        return Err(SyscallError::InvalidArgument);
    }
    while out.len() > 1 && out.ends_with('/') {
        out.pop();
    }
    if out.is_empty() {
        out.push('/');
    }
    Ok(Cow::Owned(out))
}

/// Performs the path rule matches operation.
fn path_rule_matches(rule: &str, path: &str) -> bool {
    if rule == "/" {
        return true;
    }
    if path == rule {
        return true;
    }
    if !path.starts_with(rule) {
        return false;
    }
    let bytes = path.as_bytes();
    let idx = rule.len();
    idx < bytes.len() && bytes[idx] == b'/'
}

/// Performs the enforce path for current task operation.
pub fn enforce_path_for_current_task(
    path: &str,
    want_read: bool,
    want_write: bool,
    want_execute: bool,
) -> Result<(), SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    if is_admin_task(&task) {
        return Ok(());
    }
    let path = normalize_unveil_path(path)?;
    let mgr = SILO_MANAGER.read();
    let Some(silo_id) = mgr.silo_for_task(task.id) else {
        return Ok(());
    };
    let silo = mgr.get(silo_id)?;
    if silo.sandboxed {
        return Err(SyscallError::PermissionDenied);
    }
    if silo.unveil_rules.is_empty() {
        return Ok(());
    }
    for rule in &silo.unveil_rules {
        if !path_rule_matches(&rule.path, path.as_ref()) {
            continue;
        }
        if (!want_read || rule.rights.read)
            && (!want_write || rule.rights.write)
            && (!want_execute || rule.rights.execute)
        {
            return Ok(());
        }
    }
    Err(SyscallError::PermissionDenied)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
struct UnveilRights {
    read: bool,
    write: bool,
    execute: bool,
}

impl UnveilRights {
    /// Builds this from bits.
    fn from_bits(bits: u64) -> Result<Self, SyscallError> {
        if bits & !0x7 != 0 {
            return Err(SyscallError::InvalidArgument);
        }
        Ok(Self {
            read: (bits & 0x1) != 0,
            write: (bits & 0x2) != 0,
            execute: (bits & 0x4) != 0,
        })
    }

    /// Performs the intersect operation.
    fn intersect(self, other: Self) -> Self {
        Self {
            read: self.read && other.read,
            write: self.write && other.write,
            execute: self.execute && other.execute,
        }
    }
}

#[derive(Debug, Clone)]
struct UnveilRule {
    /// Shared so snapshots can copy rules without allocating under the lock.
    path: Arc<str>,
    rights: UnveilRights,
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StrateFamily {
    SYS = 0,
    DRV = 1,
    FS = 2,
    NET = 3,
    WASM = 4,
    USR = 5,
}

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SiloState {
    Created = 0,
    Loading = 1,
    Ready = 2,
    Running = 3,
    Paused = 4,
    Stopping = 5,
    Stopped = 6,
    Crashed = 7,
    Zombie = 8,
    Destroyed = 9,
}

pub const SILO_FLAG_ADMIN: u64 = 1 << 0;
pub const SILO_FLAG_GRAPHICS: u64 = 1 << 1;
pub const SILO_FLAG_WEBRTC_NATIVE: u64 = 1 << 2;
pub const SILO_FLAG_GRAPHICS_READ_ONLY: u64 = 1 << 3;
pub const SILO_FLAG_WEBRTC_TURN_FORCE: u64 = 1 << 4;

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct SiloConfig {
    pub mem_min: u64,
    pub mem_max: u64,
    pub cpu_shares: u32,
    pub cpu_quota_us: u64,
    pub cpu_period_us: u64,
    pub cpu_affinity_mask: u64,
    pub max_tasks: u32,
    pub io_bw_read: u64,
    pub io_bw_write: u64,
    pub caps_ptr: u64,
    pub caps_len: u64,
    pub flags: u64,
    pub sid: u32,
    pub mode: u16,
    pub family: u8,
    /// CPU features that this silo requires (bitflags from `CpuFeatures`).
    pub cpu_features_required: u64,
    /// CPU features that this silo is allowed to use.
    pub cpu_features_allowed: u64,
    /// Effective XCR0 mask (computed from allowed features & host capabilities).
    pub xcr0_mask: u64,
    /// Maximum concurrent graphics sessions for this silo (0 = disabled).
    pub graphics_max_sessions: u16,
    /// Graphics session time-to-live in seconds.
    pub graphics_session_ttl_sec: u32,
    /// Reserved for ABI expansion.
    pub graphics_reserved: u16,
}

impl Default for SiloConfig {
    fn default() -> Self {
        SiloConfig {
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
            sid: 42,
            mode: 0,
            family: StrateFamily::USR as u8,
            cpu_features_required: 0,
            cpu_features_allowed: u64::MAX,
            xcr0_mask: 0,
            graphics_max_sessions: 0,
            graphics_session_ttl_sec: 0,
            graphics_reserved: 0,
        }
    }
}

impl SiloConfig {
    /// Performs the validate operation.
    fn validate(&self) -> Result<(), SyscallError> {
        if self.mode & !0o777 != 0 {
            return Err(SyscallError::InvalidArgument);
        }
        if self.mem_min > self.mem_max && self.mem_max != 0 {
            return Err(SyscallError::InvalidArgument);
        }
        // CPU shares: 0 = default weight, otherwise Linux's [2, 262144].
        if self.cpu_shares != 0
            && !(crate::process::scheduler::silo_cpu::MIN_SHARES
                ..=crate::process::scheduler::silo_cpu::MAX_SHARES)
                .contains(&self.cpu_shares)
        {
            return Err(SyscallError::InvalidArgument);
        }
        // CPU bandwidth: a quota requires a period, the period must be in
        // the sane [1 ms, 1 s] range and the quota may not exceed it.
        if self.cpu_period_us != 0
            && !(crate::process::scheduler::silo_cpu::MIN_PERIOD_US
                ..=crate::process::scheduler::silo_cpu::MAX_PERIOD_US)
                .contains(&self.cpu_period_us)
        {
            return Err(SyscallError::InvalidArgument);
        }
        if self.cpu_quota_us != 0 {
            if self.cpu_period_us == 0 || self.cpu_quota_us > self.cpu_period_us {
                return Err(SyscallError::InvalidArgument);
            }
            if self.cpu_quota_us < crate::process::scheduler::silo_cpu::MIN_QUOTA_US {
                return Err(SyscallError::InvalidArgument);
            }
        }
        // I/O bandwidth throttling is not enforced yet.
        if self.io_bw_read != 0 || self.io_bw_write != 0 {
            return Err(SyscallError::NotSupported);
        }
        if self.caps_len > MAX_SILO_CAPS as u64 {
            return Err(SyscallError::InvalidArgument);
        }
        if self.caps_len > 0 && self.caps_ptr == 0 {
            return Err(SyscallError::InvalidArgument);
        }
        if self.flags & SILO_FLAG_WEBRTC_NATIVE != 0 && self.flags & SILO_FLAG_GRAPHICS == 0 {
            return Err(SyscallError::InvalidArgument);
        }
        if self.flags & SILO_FLAG_GRAPHICS == 0 {
            if self.graphics_max_sessions != 0 || self.graphics_session_ttl_sec != 0 {
                return Err(SyscallError::InvalidArgument);
            }
        } else {
            if self.graphics_max_sessions == 0 {
                return Err(SyscallError::InvalidArgument);
            }
            if self.graphics_session_ttl_sec == 0 {
                return Err(SyscallError::InvalidArgument);
            }
        }
        Ok(())
    }
}

// The kernel keeps a local copy of the ABI `SiloConfig` because it needs
// inherent helpers (`validate`, `Default`). Any layout drift between the two
// definitions is a silent ABI corruption, so make it a compile error.
const _: () = {
    assert!(
        core::mem::size_of::<SiloConfig>() == core::mem::size_of::<strat9_abi::data::SiloConfig>()
    );
    assert!(
        core::mem::align_of::<SiloConfig>() == core::mem::align_of::<strat9_abi::data::SiloConfig>()
    );
    macro_rules! same_offset {
        ($($field:ident),* $(,)?) => {
            $(
                assert!(
                    core::mem::offset_of!(SiloConfig, $field)
                        == core::mem::offset_of!(strat9_abi::data::SiloConfig, $field)
                );
            )*
        };
    }
    same_offset!(
        mem_min,
        mem_max,
        cpu_shares,
        cpu_quota_us,
        cpu_period_us,
        cpu_affinity_mask,
        max_tasks,
        io_bw_read,
        io_bw_write,
        caps_ptr,
        caps_len,
        flags,
        sid,
        mode,
        family,
        cpu_features_required,
        cpu_features_allowed,
        xcr0_mask,
        graphics_max_sessions,
        graphics_session_ttl_sec,
        graphics_reserved,
    );
};

#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct Strat9ModuleHeader {
    pub magic: [u8; 4], // "CMOD"
    pub version: u16,
    pub cpu_arch: u8, // 0 = x86_64
    pub flags: u32,
    pub code_offset: u64,
    pub code_size: u64,
    pub data_offset: u64,
    pub data_size: u64,
    pub bss_size: u64,
    pub entry_point: u64,
    pub export_table_offset: u64,
    pub import_table_offset: u64,
    pub relocation_table_offset: u64,
    pub key_id: [u8; 8],
    pub signature: [u8; 64],
    /// CPU features required by this module (CpuFeatures bitflags). Header v2+.
    pub cpu_features_required: u64,
    pub reserved: [u8; 48],
}

impl core::fmt::Debug for Strat9ModuleHeader {
    /// Performs the fmt operation.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // SAFETY: read fields via read_unaligned to avoid UB on packed struct.
        let version = unsafe { core::ptr::addr_of!(self.version).read_unaligned() };
        let flags = unsafe { core::ptr::addr_of!(self.flags).read_unaligned() };
        let entry = unsafe { core::ptr::addr_of!(self.entry_point).read_unaligned() };
        let code_sz = unsafe { core::ptr::addr_of!(self.code_size).read_unaligned() };
        let data_sz = unsafe { core::ptr::addr_of!(self.data_size).read_unaligned() };
        f.debug_struct("Strat9ModuleHeader")
            .field("magic", &self.magic)
            .field("version", &version)
            .field("cpu_arch", &self.cpu_arch)
            .field("flags", &flags)
            .field("entry_point", &entry)
            .field("code_size", &code_sz)
            .field("data_size", &data_sz)
            .finish_non_exhaustive()
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct ModuleInfo {
    pub id: u64,
    pub format: u32, // 0 = raw/ELF, 1 = CMOD
    pub flags: u32,
    pub version: u16,
    pub cpu_arch: u8,
    pub reserved: u8,
    pub code_size: u64,
    pub data_size: u64,
    pub bss_size: u64,
    pub entry_point: u64,
    pub total_size: u64,
}

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SiloEventKind {
    /// A task was admitted and the silo entered Running.
    Started = 1,
    /// The last task was reaped (or a grace-expired silo settled to Stopped).
    Stopped = 2,
    /// Forced termination, or graceful-stop deadline expiry.
    Killed = 3,
    /// A user fault crashed the silo (see `pack_fault`).
    Crashed = 4,
    /// The silo was suspended.
    Paused = 5,
    /// The silo was resumed.
    Resumed = 6,
    /// The silo's configuration or security metadata changed (pledge,
    /// config, unveil). This is a distinct kind so consumers never mistake
    /// an update for a (re)start.
    Updated = 7,
}

#[repr(u64)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SiloFaultReason {
    PageFault = 1,
    GeneralProtection = 2,
    InvalidOpcode = 3,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct SiloEvent {
    pub silo_id: u64,
    /// Per-silo sequence number, assigned under `SILO_MANAGER`.
    ///
    /// It starts at 1 for the first event of a silo, increments for every
    /// event published for that silo and wraps at `u64::MAX`. A consumer
    /// tracking the last seen value can detect lost events (a gap, e.g.
    /// because the global ring was full) or out-of-order publication
    /// (sequence assignment and ring insertion are not one atomic step).
    pub seq: u64,
    pub kind: SiloEventKind,
    pub data0: u64,
    pub data1: u64,
    pub tick: u64,
}

// data0 encoding for Crashed:
// - bits 0..15: fault reason (SiloFaultReason)
// - bits 16..31: fault subcode (arch-specific)
// - bits 32..63: reserved
pub const FAULT_SUBCODE_SHIFT: u64 = 16;

// data0/data1 encoding for Updated:
// - pledge (syscall/CLI): data0 = raw mode, data1 = 0
// - config: data0 = raw mode, data1 = granted capability count
// - unveil: data0 = rights (read = 4, write = 2, execute = 1),
//   data1 = number of unveil rules after the change

/// Performs the pack fault operation.
pub fn pack_fault(reason: SiloFaultReason, subcode: u64) -> u64 {
    (reason as u64) | (subcode << FAULT_SUBCODE_SHIFT)
}

// ============================================================================
// Internal kernel structs
// ============================================================================

/// Lightweight per-silo activity counters.
///
/// Every counter is updated under `SILO_MANAGER`, at the same point as the
/// per-silo event sequence number, so a snapshot is internally consistent.
/// The counters measure what happened to the silo even if the global event
/// ring later drops the corresponding event; `event_seq` is the authority
/// for detecting missing events on the consumer side.
#[derive(Debug, Clone, Copy, Default)]
pub struct SiloStats {
    /// Last event sequence number published for this silo (0 = none yet).
    /// Wraps at `u64::MAX`.
    pub event_seq: u64,
    /// `Started` events: a task was admitted and the silo entered Running.
    pub starts: u64,
    /// `Stopped` events: the last task was reaped (or a grace-expired silo
    /// settled to Stopped).
    pub stops: u64,
    /// `Killed` events: forced termination or graceful-stop deadline expiry.
    pub kills: u64,
    /// `Crashed` events caused by a user fault (see `handle_user_fault`).
    pub faults: u64,
    /// `Paused` events.
    pub pauses: u64,
    /// `Resumed` events.
    pub resumes: u64,
    /// `Updated` events: pledge, config or unveil changes.
    pub updates: u64,
    /// Tasks admitted into the silo (start paths and child creation).
    pub tasks_created: u64,
    /// Tasks reaped from the silo (scheduler termination callback).
    pub tasks_terminated: u64,
}

impl SiloStats {
    /// Bumps the sequence and the counter matching `kind`, returning the new
    /// sequence number. Caller must hold `SILO_MANAGER` (write).
    fn record(&mut self, kind: SiloEventKind) -> u64 {
        self.event_seq = self.event_seq.wrapping_add(1);
        match kind {
            SiloEventKind::Started => self.starts = self.starts.wrapping_add(1),
            SiloEventKind::Stopped => self.stops = self.stops.wrapping_add(1),
            SiloEventKind::Killed => self.kills = self.kills.wrapping_add(1),
            SiloEventKind::Crashed => self.faults = self.faults.wrapping_add(1),
            SiloEventKind::Paused => self.pauses = self.pauses.wrapping_add(1),
            SiloEventKind::Resumed => self.resumes = self.resumes.wrapping_add(1),
            SiloEventKind::Updated => self.updates = self.updates.wrapping_add(1),
        }
        self.event_seq
    }
}

#[derive(Debug)]
struct Silo {
    id: SiloId,
    name: Arc<str>,
    strate_label: Option<Arc<str>>,
    state: SiloState,
    config: SiloConfig,
    mode: OctalMode,
    family: StrateFamily,
    /// Current memory usage accounted to this silo (bytes).
    /// This tracks user-space virtual regions reserved/mapped via AddressSpace APIs.
    memory_account: Arc<SiloMemoryAccount>,
    flags: u32,
    module_id: Option<u64>,
    tasks: HVec<TaskId, 64>,
    granted_caps: HVec<u64, 64>,
    granted_resources: HVec<GrantedResource, 32>,
    unveil_rules: HVec<UnveilRule, 128>,
    sandboxed: bool,
    /// Activity counters and last published event sequence (under
    /// `SILO_MANAGER`).
    stats: SiloStats,
    /// Ring buffer capturing debug output for `silo attach`.
    output_buf: Option<Box<SiloOutputBuf>>,
    /// Tick at which a graceful stop (SIGTERM) escalates to a forced kill.
    /// `None` when no graceful stop is in flight.
    stop_deadline: Option<u64>,
    /// Set when `stop_deadline` expired: the silo is `Crashed` until its last
    /// task is reaped, then it settles to `Stopped`.
    stop_timed_out: bool,
}

const SILO_OUTPUT_CAPACITY: usize = 4096;

struct SiloOutputBuf {
    buf: [u8; SILO_OUTPUT_CAPACITY],
    head: usize,
    count: usize,
}

impl core::fmt::Debug for SiloOutputBuf {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SiloOutputBuf")
            .field("count", &self.count)
            .finish()
    }
}

impl SiloOutputBuf {
    const fn new() -> Self {
        Self {
            buf: [0; SILO_OUTPUT_CAPACITY],
            head: 0,
            count: 0,
        }
    }

    fn push(&mut self, data: &[u8]) {
        for &b in data {
            let tail = (self.head + self.count) % SILO_OUTPUT_CAPACITY;
            self.buf[tail] = b;
            if self.count < SILO_OUTPUT_CAPACITY {
                self.count += 1;
            } else {
                self.head = (self.head + 1) % SILO_OUTPUT_CAPACITY;
            }
        }
    }

    fn drain(&mut self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.count);
        for i in 0..self.count {
            out.push(self.buf[(self.head + i) % SILO_OUTPUT_CAPACITY]);
        }
        self.head = 0;
        self.count = 0;
        out
    }
}

#[derive(Debug, Clone)]
pub struct SiloSnapshot {
    pub id: u32,
    pub tier: SiloTier,
    pub name: String,
    pub strate_label: Option<String>,
    pub state: SiloState,
    pub task_count: usize,
    /// Names of launched strate tasks actually visible to the scheduler.
    pub runtime_strates: Vec<String>,
    pub mem_usage_bytes: u64,
    pub mem_min_bytes: u64,
    pub mem_max_bytes: u64,
    pub mode: u16,
    pub graphics_flags: u64,
    pub graphics_max_sessions: u16,
    pub graphics_session_ttl_sec: u32,
}

#[derive(Debug, Clone)]
pub struct SiloDetailSnapshot {
    pub base: SiloSnapshot,
    pub family: StrateFamily,
    pub sandboxed: bool,
    /// Per-silo activity counters (events, tasks). See [`SiloStats`].
    pub stats: SiloStats,
    pub cpu_shares: u32,
    /// CPU bandwidth quota in microseconds (0 = unlimited).
    pub cpu_quota_us: u64,
    /// CPU bandwidth period in microseconds (0 = unset).
    pub cpu_period_us: u64,
    /// Total CPU ticks consumed by the silo (all non-idle classes).
    pub cpu_usage_ticks: u64,
    /// CPU ticks consumed in the current quota period.
    pub cpu_period_used_ticks: u64,
    /// Whether the silo is currently throttled by its CPU quota.
    pub cpu_throttled: bool,
    /// Number of throttle transitions observed for the silo.
    pub cpu_throttle_events: u64,
    pub cpu_affinity_mask: u64,
    pub max_tasks: u32,
    pub task_ids: Vec<u64>,
    pub unveil_rules: Vec<(String, u8)>,
    pub granted_caps_count: usize,
    pub cpu_features_required: u64,
    pub cpu_features_allowed: u64,
    pub xcr0_mask: u64,
    pub graphics_flags: u64,
    pub graphics_max_sessions: u16,
    pub graphics_session_ttl_sec: u32,
}

#[derive(Debug, Clone)]
pub struct SiloEventSnapshot {
    pub silo_id: u64,
    /// Per-silo event sequence number (see [`SiloEvent::seq`]).
    pub seq: u64,
    pub kind: SiloEventKind,
    pub data0: u64,
    pub data1: u64,
    pub tick: u64,
}

/// Point-in-time view of the global silo event ring.
#[derive(Debug, Clone, Copy, Default)]
pub struct SiloEventStats {
    /// Ring capacity, in events.
    pub capacity: usize,
    /// Events currently queued.
    pub queued: usize,
    /// Events discarded because the ring was full (the oldest event is
    /// dropped first). Process-wide: individual dropped events cannot be
    /// attributed to a silo without taking `SILO_MANAGER` under
    /// `SILO_EVENTS`, which the lock order forbids. Use per-silo `seq`
    /// gaps to locate what was lost.
    pub dropped: u64,
}

struct SiloManager {
    silos: BTreeMap<u32, Box<Silo>>,
    task_to_silo: BTreeMap<TaskId, u32>,
    /// SIDs whose silo has been destroyed. They are never reused so a stale
    /// capability (which stores only the SID) can never authorize a future
    /// silo. Bounded by the u32 SID space.
    retired_sids: BTreeSet<u32>,
}

const SILO_EVENTS_CAPACITY: usize = 256;

// ============================================================================
// Locking model
// ============================================================================
//
// `SILO_MANAGER` protects the silo registry (the `SiloManager` value) and is
// now a reader-writer lock: read paths (task lookups, path/capability
// enforcement, snapshots, IPC identity, info queries) take `read()` and can
// run concurrently; structural mutations (create/config/attach/start/stop/
// kill/suspend/resume/rename/pledge/unveil/sandbox/limit/destroy, task
// registration/termination) take `write()`.
//
// `SILO_EVENTS` protects the event ring only. Established lock order:
//
//     SILO_MANAGER  ->  SILO_EVENTS
//     SILO_MANAGER  ->  scheduler
//     SILO_MANAGER  ->  MODULE_REGISTRY
//     VMALLOC       ->  SILO_MANAGER
//     capabilities  ->  SILO_MANAGER is FORBIDDEN (capabilities come after)
//
// MODULE_REGISTRY is never held while taking SILO_MANAGER: module
// attach/detach happens under the silo lock, and code that only needs the
// module registry (module syscalls, pending-launch rollback after the silo
// guard is dropped) never re-enters the silo manager.
//
// SILO_EVENTS must never be held while taking SILO_MANAGER. In practice the
// two are never held together: every event push happens after the manager
// guard is dropped (or on a path that never took it).
//
// `RwLock` is writer-preferring and NOT reentrant: do not call
// `SILO_MANAGER.read()` again while a reader guard is held if a writer may be
// waiting, and never take `write()` under a guard of either kind.
static SILO_EVENTS: SpinLock<FixedQueue<SiloEvent, SILO_EVENTS_CAPACITY>> =
    SpinLock::new(FixedQueue::new());

/// Events discarded because [`SILO_EVENTS`] was full, since boot.
static SILO_EVENT_DROPS: AtomicU64 = AtomicU64::new(0);

/// Returns a consistent view of the global silo event ring.
pub fn event_stats() -> SiloEventStats {
    let events = SILO_EVENTS.lock();
    SiloEventStats {
        capacity: SILO_EVENTS_CAPACITY,
        queued: events.len(),
        dropped: SILO_EVENT_DROPS.load(Ordering::Relaxed),
    }
}

/// Pushes `ev` into `queue`, dropping the oldest entry when it is full.
///
/// Returns `true` when an entry was dropped (the caller accounts it).
fn push_ring<T, const N: usize>(queue: &mut FixedQueue<T, N>, ev: T) -> bool {
    let dropped = queue.is_full();
    if dropped {
        let _ = queue.pop_front();
    }
    if queue.push_back(ev).is_err() {
        panic!("queue push must succeed after dropping oldest entry");
    }
    dropped
}

/// Append an event to the global silo event ring (drops the oldest when full).
///
/// Callers must not hold `SILO_MANAGER` (see the locking model above): collect
/// the event data under the manager guard, drop it, then call this. A dropped
/// event is counted in [`SILO_EVENT_DROPS`]; consumers detect their own losses
/// through gaps in the per-silo `SiloEvent::seq` numbers.
fn push_event(ev: SiloEvent) {
    let mut events = SILO_EVENTS.lock();
    if push_ring(&mut events, ev) {
        SILO_EVENT_DROPS.fetch_add(1, Ordering::Relaxed);
    }
}

impl SiloManager {
    /// Creates a new instance.
    const fn new() -> Self {
        SiloManager {
            silos: BTreeMap::new(),
            task_to_silo: BTreeMap::new(),
            retired_sids: BTreeSet::new(),
        }
    }

    /// Creates silo.
    ///
    /// `config.sid == 0` means "auto-assign" (ABI contract): the kernel picks
    /// the lowest free User-tier SID. Explicit SIDs are accepted for boot
    /// services but can never be reused once retired.
    fn create_silo(&mut self, config: &SiloConfig) -> Result<SiloId, SyscallError> {
        let sid = if config.sid == 0 {
            let mut candidate = 1000u32;
            while self.silos.contains_key(&candidate) || self.retired_sids.contains(&candidate) {
                candidate = candidate.checked_add(1).ok_or(SyscallError::OutOfMemory)?;
            }
            candidate
        } else {
            config.sid
        };
        let id = SiloId::new(sid);
        if self.silos.contains_key(&id.sid) || self.retired_sids.contains(&id.sid) {
            return Err(SyscallError::AlreadyExists);
        }

        kernel_check_spawn_invariants(&id, &OctalMode::from_octal(config.mode))?;

        let mut name = String::from("silo-");
        name.push_str(&id.sid.to_string());

        let family = decode_family(config.family)?;

        let mut stored_config = *config;
        stored_config.sid = id.sid;

        let silo = Silo {
            id,
            name: Arc::from(name),
            strate_label: None,
            state: SiloState::Created,
            config: stored_config,
            mode: OctalMode::from_octal(config.mode),
            family,
            memory_account: Arc::new(SiloMemoryAccount::new(config.mem_max)),
            flags: config.flags as u32,
            module_id: None,
            tasks: HVec::new(),
            granted_caps: HVec::new(),
            granted_resources: HVec::new(),
            unveil_rules: HVec::new(),
            sandboxed: false,
            stats: SiloStats::default(),
            output_buf: None,
            stop_deadline: None,
            stop_timed_out: false,
        };

        self.silos.insert(id.sid, Box::new(silo));
        Ok(id)
    }

    /// Returns mut.
    fn get_mut(&mut self, id: u32) -> Result<&mut Silo, SyscallError> {
        self.silos
            .get_mut(&id)
            .map(Box::as_mut)
            .ok_or(SyscallError::BadHandle)
    }

    /// Performs the get operation.
    fn get(&self, id: u32) -> Result<&Silo, SyscallError> {
        self.silos
            .get(&id)
            .map(Box::as_ref)
            .ok_or(SyscallError::BadHandle)
    }

    /// Maps task.
    fn map_task(&mut self, task_id: TaskId, silo_id: u32) {
        self.task_to_silo.insert(task_id, silo_id);
    }

    /// Unmaps task.
    fn unmap_task(&mut self, task_id: TaskId) {
        self.task_to_silo.remove(&task_id);
    }

    /// Performs the silo for task operation.
    fn silo_for_task(&self, task_id: TaskId) -> Option<u32> {
        if let Some(silo_id) = self.task_to_silo.get(&task_id).copied() {
            return Some(silo_id);
        }

        // Critical boot fallback: boot-time registration avoids BTreeMap inserts
        // while holding SILO_MANAGER to eliminate allocator re-entrancy risk on
        // the fragile early-init path.
        self.silos
            .iter()
            .find_map(|(sid, silo)| silo.tasks.iter().any(|tid| *tid == task_id).then_some(*sid))
    }
}

/// Performs the kernel check spawn invariants operation.
pub fn kernel_check_spawn_invariants(id: &SiloId, mode: &OctalMode) -> Result<(), SyscallError> {
    if id.tier == SiloTier::User && !mode.hardware.is_empty() {
        return Err(SyscallError::PermissionDenied);
    }
    if id.tier == SiloTier::User && !mode.control.is_empty() {
        return Err(SyscallError::PermissionDenied);
    }
    Ok(())
}

/// Performs the decode family operation.
fn decode_family(raw: u8) -> Result<StrateFamily, SyscallError> {
    match raw {
        0 => Ok(StrateFamily::SYS),
        1 => Ok(StrateFamily::DRV),
        2 => Ok(StrateFamily::FS),
        3 => Ok(StrateFamily::NET),
        4 => Ok(StrateFamily::WASM),
        5 => Ok(StrateFamily::USR),
        _ => Err(SyscallError::InvalidArgument),
    }
}

static SILO_MANAGER: RwLock<SiloManager> = RwLock::new(SiloManager::new());
static BOOT_REG_IN_PROGRESS: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

const SILO_ADMIN_RESOURCE: usize = 0;
const MAX_SILO_CAPS: usize = 64;
const MAX_MODULE_BLOB_LEN: usize = 64 * 1024 * 1024; // 64 MiB for large preloaded user modules such as strate-wasm
const IPC_STREAM_DATA: u32 = 0xFFFF_FFFE;
const IPC_STREAM_EOF: u32 = 0xFFFF_FFFF;
const MODULE_FLAG_SIGNED: u32 = 1 << 0;
const MODULE_FLAG_KERNEL: u32 = 1 << 1;

/// Grace period between a graceful stop (SIGTERM) and the forced kill of the
/// silo tasks that are still alive. At `TIMER_HZ = 100` this is 500 ticks.
pub const STOP_GRACE_TIMEOUT_SECS: u64 = 5;

/// Deadline (in scheduler ticks) for a graceful stop started at `now`.
fn stop_grace_deadline(now: u64) -> u64 {
    let grace = crate::arch::timer::TIMER_HZ
        .saturating_mul(STOP_GRACE_TIMEOUT_SECS)
        .max(1);
    now.saturating_add(grace)
}

/// State a silo settles to when its last task terminates.
///
/// A timeout-escalated silo (`Crashed` with `stop_timed_out`) settles to
/// `Stopped`; a fault-crashed one keeps `Crashed`.
fn settle_on_empty(state: SiloState, stop_timed_out: bool) -> Option<SiloState> {
    match state {
        SiloState::Running | SiloState::Paused | SiloState::Stopping => Some(SiloState::Stopped),
        SiloState::Crashed if stop_timed_out => Some(SiloState::Stopped),
        _ => None,
    }
}

/// Reads user config.
fn read_user_config(ptr: u64) -> Result<SiloConfig, SyscallError> {
    if ptr == 0 {
        return Err(SyscallError::Fault);
    }
    const SIZE: usize = core::mem::size_of::<SiloConfig>();
    let user = UserSliceRead::new(ptr, SIZE)?;
    let mut buf = [0u8; SIZE];
    user.copy_to(&mut buf);
    // SAFETY: We copied the exact bytes for SiloConfig from userspace.
    let config = unsafe { core::ptr::read_unaligned(buf.as_ptr() as *const SiloConfig) };
    Ok(config)
}

/// Reads caps list.
fn read_caps_list(ptr: u64, len: u64) -> Result<Vec<u64>, SyscallError> {
    if len == 0 {
        return Ok(Vec::new());
    }
    if len > MAX_SILO_CAPS as u64 {
        return Err(SyscallError::InvalidArgument);
    }
    let byte_len = len as usize * core::mem::size_of::<u64>();
    let user = UserSliceRead::new(ptr, byte_len)?;
    let bytes = user.read_to_vec();
    let mut out = Vec::with_capacity(len as usize);
    for chunk in bytes.chunks_exact(8) {
        let mut arr = [0u8; 8];
        arr.copy_from_slice(chunk);
        out.push(u64::from_le_bytes(arr));
    }
    Ok(out)
}

/// Reads module stream from port.
fn read_module_stream_from_port(
    port: &alloc::sync::Arc<port::Port>,
) -> Result<Vec<u8>, SyscallError> {
    let mut out = Vec::new();
    loop {
        let msg = port.recv().map_err(|_| SyscallError::BadHandle)?;

        if msg.msg_type == IPC_STREAM_EOF {
            break;
        }
        if msg.msg_type != IPC_STREAM_DATA {
            return Err(SyscallError::InvalidArgument);
        }
        if msg.flags != 0 {
            return Err(SyscallError::InvalidArgument);
        }

        let chunk_len = u16::from_le_bytes([msg.payload[0], msg.payload[1]]) as usize;
        if chunk_len == 0 {
            break;
        }
        if chunk_len > msg.payload.len() - 2 {
            return Err(SyscallError::InvalidArgument);
        }
        if out.len().saturating_add(chunk_len) > MAX_MODULE_BLOB_LEN {
            return Err(SyscallError::InvalidArgument);
        }

        out.extend_from_slice(&msg.payload[2..2 + chunk_len]);
    }
    Ok(out)
}

/// Parses module header.
fn parse_module_header(data: &[u8]) -> Result<Option<Strat9ModuleHeader>, SyscallError> {
    const MAGIC: [u8; 4] = *b"CMOD";
    let header_size = core::mem::size_of::<Strat9ModuleHeader>();

    if data.len() < MAGIC.len() {
        return Ok(None);
    }
    if data[0..4] != MAGIC {
        return Ok(None);
    }
    if data.len() < header_size {
        return Err(SyscallError::InvalidArgument);
    }

    // SAFETY: We checked length, and we read unaligned from a byte slice.
    let header = unsafe { core::ptr::read_unaligned(data.as_ptr() as *const Strat9ModuleHeader) };

    if header.version != 1 && header.version != 2 {
        return Err(SyscallError::InvalidArgument);
    }
    if header.cpu_arch != 0 {
        return Err(SyscallError::InvalidArgument);
    }
    // The signed payload starts after the header: code/data must live there
    // too, otherwise part of an executable section is unsigned header bytes.
    if header.code_size > 0 && header.code_offset < header_size as u64 {
        return Err(SyscallError::InvalidArgument);
    }
    if header.data_size > 0 && header.data_offset < header_size as u64 {
        return Err(SyscallError::InvalidArgument);
    }

    let version = unsafe { core::ptr::addr_of!(header.version).read_unaligned() };
    let req = if version >= 2 {
        unsafe { core::ptr::addr_of!(header.cpu_features_required).read_unaligned() }
    } else {
        0
    };
    if req != 0 {
        let host = crate::arch::cpuid::host();
        let required = crate::arch::cpuid::CpuFeatures::from_bits_truncate(req);
        if !host.features.contains(required) {
            log::warn!(
                "[cmod] module requires CPU features {:#x} but host has {:#x}",
                req,
                host.features.bits()
            );
            return Err(SyscallError::InvalidArgument);
        }
    }

    let data_len = data.len() as u64;
    let code_end = header
        .code_offset
        .checked_add(header.code_size)
        .ok_or(SyscallError::InvalidArgument)?;
    let data_end = header
        .data_offset
        .checked_add(header.data_size)
        .ok_or(SyscallError::InvalidArgument)?;
    if code_end > data_len || data_end > data_len {
        return Err(SyscallError::InvalidArgument);
    }
    if header.entry_point >= header.code_size && header.code_size != 0 {
        return Err(SyscallError::InvalidArgument);
    }
    if header.export_table_offset > data_len
        || header.import_table_offset > data_len
        || header.relocation_table_offset > data_len
    {
        return Err(SyscallError::InvalidArgument);
    }

    // Segmentation rules: code/data must not overlap and must be page-aligned.
    const PAGE_SIZE: u64 = 4096;
    if header.code_size > 0 {
        if header.code_offset % PAGE_SIZE != 0 || header.code_size % PAGE_SIZE != 0 {
            return Err(SyscallError::InvalidArgument);
        }
    }
    if header.data_size > 0 {
        if header.data_offset % PAGE_SIZE != 0 || header.data_size % PAGE_SIZE != 0 {
            return Err(SyscallError::InvalidArgument);
        }
    }
    let code_range = header.code_offset..code_end;
    let data_range = header.data_offset..data_end;
    if code_range.start < data_range.end && data_range.start < code_range.end {
        return Err(SyscallError::InvalidArgument);
    }

    // Flags/signature checks (Ed25519 cryptographic verification).
    //
    // Security: the signed payload is code+data ONLY (after the header).
    // The header (containing key_id and signature) is NOT signed. This
    // prevents an attacker from embedding a known key_id to trick the
    // kernel into looking up a legitimate key while verifying a bad sig.
    if header.flags & MODULE_FLAG_SIGNED != 0 {
        // Compute offsets from the packed struct layout : never hardcode.
        let key_id_offset = core::mem::offset_of!(Strat9ModuleHeader, key_id);
        let sig_offset = core::mem::offset_of!(Strat9ModuleHeader, signature);
        let header_size = core::mem::size_of::<Strat9ModuleHeader>();

        // Payload = everything after the header (code + data sections).
        // This is what was actually signed.
        let payload = if data.len() > header_size {
            &data[header_size..]
        } else {
            return Err(SyscallError::InvalidArgument);
        };

        let result = crate::crypto::verify_cmod_signature(data, key_id_offset, sig_offset, payload);

        match result {
            crate::crypto::VerifyResult::Valid => {
                log::info!("[cmod] Ed25519 signature verified");
            }
            crate::crypto::VerifyResult::Unsigned => {
                log::warn!("[cmod] MODULE_FLAG_SIGNED set but signature is zero");
                return Err(SyscallError::PermissionDenied);
            }
            crate::crypto::VerifyResult::KeyNotFound => {
                log::warn!("[cmod] no trusted key for id {:02x?}", header.key_id);
                return Err(SyscallError::PermissionDenied);
            }
            crate::crypto::VerifyResult::InvalidSignature => {
                log::warn!("[cmod] Ed25519 verification FAILED");
                return Err(SyscallError::PermissionDenied);
            }
        }
    }
    if header.flags & MODULE_FLAG_KERNEL != 0 {
        // Kernel modules are allowed only when loaded by admin (already enforced).
    }

    Ok(Some(header))
}

/// Reads u32 le.
fn read_u32_le(data: &[u8], offset: usize) -> Result<u32, SyscallError> {
    let end = offset.checked_add(4).ok_or(SyscallError::InvalidArgument)?;
    if end > data.len() {
        return Err(SyscallError::InvalidArgument);
    }
    let mut buf = [0u8; 4];
    buf.copy_from_slice(&data[offset..end]);
    Ok(u32::from_le_bytes(buf))
}

/// Reads u64 le.
fn read_u64_le(data: &[u8], offset: usize) -> Result<u64, SyscallError> {
    let end = offset.checked_add(8).ok_or(SyscallError::InvalidArgument)?;
    if end > data.len() {
        return Err(SyscallError::InvalidArgument);
    }
    let mut buf = [0u8; 8];
    buf.copy_from_slice(&data[offset..end]);
    Ok(u64::from_le_bytes(buf))
}

/// Performs the resolve export offset operation.
fn resolve_export_offset(module: &ModuleImage, ordinal: u64) -> Result<u64, SyscallError> {
    let header = module.header.ok_or(SyscallError::InvalidArgument)?;
    if header.export_table_offset == 0 {
        return Err(SyscallError::NotFound);
    }
    let table_off = header.export_table_offset as usize;
    let count = read_u32_le(module.data.as_slice(), table_off)? as u64;
    if ordinal >= count {
        return Err(SyscallError::InvalidArgument);
    }
    // Layout: u32 count + u32 reserved, then u64 entries.
    let entries_off = table_off
        .checked_add(8)
        .ok_or(SyscallError::InvalidArgument)?;
    let ordinal_off = (ordinal as usize)
        .checked_mul(8)
        .ok_or(SyscallError::InvalidArgument)?;
    let entry_off = entries_off
        .checked_add(ordinal_off)
        .ok_or(SyscallError::InvalidArgument)?;
    let rva = read_u64_le(module.data.as_slice(), entry_off)?;
    // The exported symbol must land inside the registered image: never hand
    // userspace an address derived from an unchecked RVA.
    let absolute = header
        .code_offset
        .checked_add(rva)
        .ok_or(SyscallError::InvalidArgument)?;
    if absolute >= module.data.len() as u64 {
        return Err(SyscallError::InvalidArgument);
    }
    Ok(absolute)
}

/// Performs the require silo admin operation.
pub fn require_silo_admin() -> Result<(), SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    let required = CapPermissions {
        read: false,
        write: false,
        execute: false,
        grant: true,
        revoke: false,
    };

    if task
        .process
        .capabilities
        .lock()
        .has_resource_with_permissions(ResourceType::Silo, SILO_ADMIN_RESOURCE, required)
    {
        Ok(())
    } else {
        Err(SyscallError::PermissionDenied)
    }
}

/// Performs the resolve silo handle operation.
fn resolve_silo_handle(handle: u64, required: CapPermissions) -> Result<u32, SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    let cap_id = CapId::from_raw(handle);
    let cap = task
        .process
        .capability(cap_id)
        .ok_or(SyscallError::BadHandle)?;

    // Ensure this is a Silo capability and permissions are sufficient.
    if cap.resource_type != ResourceType::Silo {
        return Err(SyscallError::BadHandle);
    }

    if (!required.read || cap.permissions.read)
        && (!required.write || cap.permissions.write)
        && (!required.execute || cap.permissions.execute)
        && (!required.grant || cap.permissions.grant)
        && (!required.revoke || cap.permissions.revoke)
    {
        Ok(cap.resource as u32)
    } else {
        Err(SyscallError::PermissionDenied)
    }
}

// ============================================================================
// Module registry (temporary blob store for .cmod/ELF)
// ============================================================================

#[derive(Debug, Clone)]
enum ModuleData {
    Owned(Arc<[u8]>),
    Static(&'static [u8]),
}

impl ModuleData {
    fn as_slice(&self) -> &[u8] {
        match self {
            ModuleData::Owned(data) => data,
            ModuleData::Static(data) => data,
        }
    }

    fn len(&self) -> usize {
        self.as_slice().len()
    }
}

/// Validate and prepare a module blob *outside* any lock.
///
/// Parsing includes Ed25519 verification for signed CMOD images, which is far
/// too expensive to run with `MODULE_REGISTRY` held (interrupts disabled).
fn prepare_owned_module(
    data: Vec<u8>,
) -> Result<(ModuleData, Option<Strat9ModuleHeader>), SyscallError> {
    let header = parse_module_header(&data)?;
    Ok((
        ModuleData::Owned(Arc::from(data.into_boxed_slice())),
        header,
    ))
}

/// Validate and prepare a static (initfs) module image outside any lock.
fn prepare_static_module(
    data: &'static [u8],
) -> Result<(ModuleData, Option<Strat9ModuleHeader>), SyscallError> {
    let header = parse_module_header(data)?;
    Ok((ModuleData::Static(data), header))
}

#[derive(Debug)]
struct ModuleImage {
    id: u64,
    data: ModuleData,
    header: Option<Strat9ModuleHeader>,
    /// Number of silos that currently have this image attached.
    refs: u32,
    /// Whether the registry owns the image and drops it with the last
    /// attachment. Kernel-spawned strates (`kernel_spawn_strate`) have no
    /// external capability that could unload them, so they are
    /// auto-released. Images loaded through `SYS_MODULE_LOAD` stay owned by
    /// their capability until `SYS_MODULE_UNLOAD`.
    auto_release: bool,
}

struct ModuleRegistry {
    modules: BTreeMap<u64, ModuleImage>,
    next_id: u64,
}

impl ModuleRegistry {
    /// Creates a new instance.
    const fn new() -> Self {
        ModuleRegistry {
            modules: BTreeMap::new(),
            next_id: 1,
        }
    }

    // Both storage paths share the same namespace. Never recycle IDs: stale
    // module capabilities must not resolve to a later registration.
    fn allocate_id(&mut self) -> Result<u64, SyscallError> {
        let id = self.next_id;
        self.next_id = id.checked_add(1).ok_or(SyscallError::OutOfMemory)?;
        Ok(id)
    }

    /// Insert an already validated/parsed module. Only small allocations
    /// (ID, map node) happen under the registry lock.
    ///
    /// `auto_release` selects the owner: the registry (kernel-spawned
    /// strates) or the loader's capability (`SYS_MODULE_LOAD`).
    fn insert_prepared(
        &mut self,
        data: ModuleData,
        header: Option<Strat9ModuleHeader>,
        auto_release: bool,
    ) -> Result<u64, SyscallError> {
        let id = self.allocate_id()?;
        self.modules.insert(
            id,
            ModuleImage {
                id,
                data,
                header,
                refs: 0,
                auto_release,
            },
        );
        Ok(id)
    }

    /// Performs the get operation.
    fn get(&self, id: u64) -> Option<&ModuleImage> {
        self.modules.get(&id)
    }

    /// Performs the remove operation.
    fn remove(&mut self, id: u64) -> Option<ModuleImage> {
        self.modules.remove(&id)
    }

    /// Record one silo attachment. Returns `false` when the image is gone.
    fn attach(&mut self, id: u64) -> bool {
        match self.modules.get_mut(&id) {
            Some(module) => {
                module.refs = module.refs.saturating_add(1);
                true
            }
            None => false,
        }
    }

    /// Drop one silo attachment.
    ///
    /// Returns the image to drop *outside* the registry lock when the last
    /// attachment of an auto-released module is gone. Capability-owned
    /// images stay registered with zero attachments until unloaded.
    fn detach(&mut self, id: u64) -> Option<ModuleImage> {
        let remove = match self.modules.get_mut(&id) {
            Some(module) => {
                module.refs = module.refs.saturating_sub(1);
                module.refs == 0 && module.auto_release
            }
            None => return None,
        };
        if remove {
            self.modules.remove(&id)
        } else {
            None
        }
    }

    /// Number of silo attachments of `id` (`None` when the image is gone).
    fn attachment_count(&self, id: u64) -> Option<u32> {
        self.modules.get(&id).map(|module| module.refs)
    }
}

static MODULE_REGISTRY: SpinLock<ModuleRegistry> = SpinLock::new(ModuleRegistry::new());

/// Release one silo attachment of `module_id`.
///
/// Takes and releases `MODULE_REGISTRY` here; the (possibly removed) image
/// is dropped after the lock, so module-data deallocation never happens
/// under it.
fn detach_module(module_id: u64) {
    let removed = MODULE_REGISTRY.lock().detach(module_id);
    drop(removed);
}

/// Performs the extract strate label operation.
fn extract_strate_label(path: &str) -> Option<String> {
    let prefix = "/srv/strate-fs-";
    let rest = path.strip_prefix(prefix)?;
    let mut parts = rest.split('/').filter(|p| !p.is_empty());
    let _strate_type = parts.next()?;
    let label = parts.next()?;
    if label.is_empty() || parts.next().is_some() {
        return None;
    }
    Some(sanitize_label(label))
}

/// Performs the sanitize label operation.
fn sanitize_label(raw: &str) -> String {
    let mut out = String::new();
    for b in raw.bytes().take(31) {
        let ok = (b as char).is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.';
        out.push(if ok { b as char } else { '_' });
    }
    if out.is_empty() {
        String::from("default")
    } else {
        out
    }
}

/// Returns whether valid label.
fn is_valid_label(raw: &str) -> bool {
    if raw.is_empty() || raw.len() > 31 {
        return false;
    }
    raw.bytes()
        .all(|b| (b as char).is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
}

/// Sets current silo label from path.
pub fn set_current_silo_label_from_path(path: &str) -> Result<(), SyscallError> {
    let Some(label) = extract_strate_label(path) else {
        return Ok(());
    };
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    let mut mgr = SILO_MANAGER.write();
    let Some(silo_id) = mgr.silo_for_task(task.id) else {
        return Ok(());
    };
    let silo = mgr.get_mut(silo_id)?;
    // Do not overwrite a label that was already set (e.g. by kernel_spawn_strate).
    // The spawner's requested label takes precedence over the default path-derived one.
    if silo.strate_label.is_none() {
        silo.strate_label = Some(Arc::from(label));
    }
    Ok(())
}

/// Performs the current task silo label operation.
pub fn current_task_silo_label() -> Option<String> {
    let task = current_task_clone()?;
    let mgr = SILO_MANAGER.read();
    let silo_id = mgr.silo_for_task(task.id)?;
    let silo = mgr.get(silo_id).ok()?;
    silo.strate_label.as_deref().map(String::from)
}

/// Performs the list silos snapshot operation.
pub fn list_silos_snapshot() -> Vec<SiloSnapshot> {
    // Preallocate outside the registry lock. Capturing Arc references and fixed
    // task arrays cannot allocate; strings and runtime lookups happen afterwards.
    let rows = loop {
        let capacity = SILO_MANAGER.read().silos.len();
        let mut rows = Vec::with_capacity(capacity);
        let mgr = SILO_MANAGER.read();
        if mgr.silos.len() > rows.capacity() {
            continue;
        }
        for s in mgr.silos.values() {
            rows.push((
                s.id,
                s.name.clone(),
                s.strate_label.clone(),
                s.state,
                s.config,
                s.memory_account.clone(),
                s.tasks.clone(),
            ));
        }
        break rows;
    };
    rows.into_iter()
        .map(|(id, name, label, state, config, account, tasks)| {
            let runtime_strates = runtime_strate_names(&tasks, label.as_deref());
            SiloSnapshot {
                id: id.sid,
                tier: id.tier,
                name: String::from(name.as_ref()),
                strate_label: label.as_deref().map(String::from),
                state,
                task_count: tasks.len(),
                runtime_strates,
                mem_usage_bytes: account.used(),
                mem_min_bytes: config.mem_min,
                mem_max_bytes: config.mem_max,
                mode: config.mode,
                graphics_flags: config.flags
                    & (SILO_FLAG_GRAPHICS
                        | SILO_FLAG_WEBRTC_NATIVE
                        | SILO_FLAG_GRAPHICS_READ_ONLY
                        | SILO_FLAG_WEBRTC_TURN_FORCE),
                graphics_max_sessions: config.graphics_max_sessions,
                graphics_session_ttl_sec: config.graphics_session_ttl_sec,
            }
        })
        .collect()
}

fn runtime_strate_names(tasks: &HVec<TaskId, 64>, boot_label: Option<&str>) -> Vec<String> {
    let mut names = Vec::new();
    for tid in tasks {
        if let Some(task) = crate::process::get_task_by_id(*tid) {
            if task.get_state() == crate::process::TaskState::Dead {
                continue;
            }
            if let Some((_, name)) = task
                .name
                .split_once("/strate-admin-")
                .or_else(|| task.name.split_once("/strate-"))
            {
                names.push(String::from(name));
            } else if task.is_kernel() {
                if let Some(label) = boot_label {
                    names.push(String::from(label));
                }
            }
        }
    }
    names
}

/// Return silo identity + memory accounting for a task, if the task belongs to a silo.
///
/// Tuple layout:
/// - silo id (u32)
/// - optional label
/// - current usage bytes
/// - configured minimum bytes
/// - configured maximum bytes (0 = unlimited)
/// Best-effort, non-blocking silo lookup for allocator-internal accounting.
///
/// Uses `try_read` so that callers running under IRQs-disabled conditions
/// (e.g. inside vmalloc) do not deadlock when SILO_MANAGER is already held
/// by an outer call on the same CPU.  Returns `None` if the lock is contended
/// (including a waiting writer, by design of the writer-preferring lock)
/// or if the task is not registered in any silo.
pub fn try_silo_id_for_task(task_id: TaskId) -> Option<u32> {
    SILO_MANAGER.try_read()?.silo_for_task(task_id)
}

/// Best-effort read of a silo's CPU control config:
/// `(cpu_shares, cpu_quota_us, cpu_period_us)`.
///
/// Non-blocking (`try_read`) so it is safe to call from scheduler safe
/// points (deferred tick accounting) without inverting the
/// `SILO_MANAGER -> scheduler` lock order.  Returns `None` when the registry
/// is contended or the silo does not exist.
pub fn try_silo_cpu_config(silo_id: u32) -> Option<(u32, u64, u64)> {
    let mgr = SILO_MANAGER.try_read()?;
    let silo = mgr.get(silo_id).ok()?;
    Some((
        silo.config.cpu_shares,
        silo.config.cpu_quota_us,
        silo.config.cpu_period_us,
    ))
}

pub fn silo_info_for_task(task_id: TaskId) -> Option<(u32, Option<String>, u64, u64, u64)> {
    let mgr = SILO_MANAGER.read();
    let silo_id = mgr.silo_for_task(task_id)?;
    let silo = mgr.get(silo_id).ok()?;
    Some((
        silo.id.sid,
        silo.strate_label.as_deref().map(String::from),
        silo.memory_account.used(),
        silo.config.mem_min,
        silo.config.mem_max,
    ))
}

/// Identity of the silo owning `task_id`, for IPC label stamping.
///
/// Cheaper than `silo_info_for_task` + `list_silos_snapshot`: one lookup,
/// no label clone, no snapshot of every other silo.
pub fn silo_identity_for_task(task_id: TaskId) -> Option<(u32, SiloTier, StrateFamily)> {
    let mgr = SILO_MANAGER.read();
    let silo_id = mgr.silo_for_task(task_id)?;
    let silo = mgr.get(silo_id).ok()?;
    Some((silo.id.sid, silo.id.tier, silo.family))
}

/// Performs the resolve volume resource from dev path operation.
fn resolve_volume_resource_from_dev_path(dev_path: &str) -> Result<usize, SyscallError> {
    match dev_path {
        "/dev/sda" => ahci::get_device()
            .map(|d| d as *const _ as usize)
            .ok_or(SyscallError::NotFound),
        "/dev/vda" => virtio_block::get_device()
            .map(|d| d as *const _ as usize)
            .ok_or(SyscallError::NotFound),
        _ => Err(SyscallError::NotFound),
    }
}

/// Compute the effective XCR0 mask for a silo from its allowed CPU features.
fn compute_silo_xcr0(config: &SiloConfig) -> u64 {
    use crate::arch::cpuid::{xcr0_for_features, CpuFeatures};
    let allowed = CpuFeatures::from_bits_truncate(config.cpu_features_allowed);
    xcr0_for_features(allowed)
}

/// Rolls back a manual launch until its task has been published.
struct PendingStrateLaunch {
    module_id: u64,
    silo_id: Option<u32>,
    committed: bool,
}

impl Drop for PendingStrateLaunch {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        if let Some(sid) = self.silo_id {
            // The registry guard is a temporary of this statement: it is
            // released before MODULE_REGISTRY is taken below (documented
            // order: SILO_MANAGER -> MODULE_REGISTRY).
            SILO_MANAGER.write().silos.remove(&sid);
        }
        // Exactly one attachment was recorded at silo creation (or none if
        // creation failed): release it. Auto-released images disappear
        // with their last attachment.
        detach_module(self.module_id);
    }
}

/// Performs the kernel spawn strate operation.
pub fn kernel_spawn_strate(
    elf_data: &[u8],
    label: Option<&str>,
    dev_path: Option<&str>,
) -> Result<u32, SyscallError> {
    let module_id = {
        // Parse, copy and (for signed CMOD) verify outside the registry lock.
        let (module_data, header) = prepare_owned_module(elf_data.to_vec())?;
        let mut registry = MODULE_REGISTRY.lock();
        // No module capability is ever issued for a kernel-spawned strate:
        // the registry owns the image and releases it with the last silo.
        registry.insert_prepared(module_data, header, true)?
    };

    let mut pending = PendingStrateLaunch {
        module_id,
        silo_id: None,
        committed: false,
    };
    let silo_id = {
        let mut mgr = SILO_MANAGER.write();
        // For kernel_spawn_strate (manual command), we auto-assign SID > 1000.
        // In a production system, this would follow the "42" rule from Init.
        let mut sid = 1000u32;
        while mgr.silos.contains_key(&sid) || mgr.retired_sids.contains(&sid) {
            sid = sid.checked_add(1).ok_or(SyscallError::OutOfMemory)?;
        }

        let id = SiloId::new(sid);
        let requested_label = label
            .map(sanitize_label)
            .unwrap_or_else(|| alloc::format!("inst-{}", id.sid));

        if mgr
            .silos
            .values()
            .any(|s| s.strate_label.as_deref() == Some(requested_label.as_str()))
        {
            return Err(SyscallError::AlreadyExists);
        }

        let mut cfg = SiloConfig {
            sid: id.sid,
            mode: 0o000,
            family: StrateFamily::USR as u8,
            ..SiloConfig::default()
        };
        cfg.xcr0_mask = compute_silo_xcr0(&cfg);

        let silo = Silo {
            id,
            name: Arc::from(alloc::format!("silo-{}", id.sid)),
            strate_label: Some(Arc::from(requested_label)),
            state: SiloState::Loading,
            config: cfg,
            mode: OctalMode::from_octal(0),
            family: StrateFamily::USR,
            memory_account: Arc::new(SiloMemoryAccount::new(cfg.mem_max)),
            flags: 0,
            module_id: Some(module_id),
            tasks: HVec::new(),
            granted_caps: HVec::new(),
            granted_resources: HVec::new(),
            unveil_rules: HVec::new(),
            sandboxed: false,
            stats: SiloStats::default(),
            output_buf: None,
            stop_deadline: None,
            stop_timed_out: false,
        };

        // Record the attachment while holding SILO_MANAGER (documented
        // order: SILO_MANAGER -> MODULE_REGISTRY). On failure the silo is
        // not published and `pending` releases the module.
        if !MODULE_REGISTRY.lock().attach(module_id) {
            return Err(SyscallError::BadHandle);
        }
        mgr.silos.insert(id.sid, Box::new(silo));
        id.sid
    };

    pending.silo_id = Some(silo_id);
    let module_data = {
        let registry = MODULE_REGISTRY.lock();
        let module = registry.get(module_id).ok_or(SyscallError::BadHandle)?;
        module.data.clone()
    };

    let mut seed_caps = Vec::new();
    seed_caps.push(create_silo_admin_capability());
    if let Some(path) = dev_path {
        let resource = resolve_volume_resource_from_dev_path(path)?;
        let cap = get_capability_manager().create_capability(
            ResourceType::Volume,
            resource,
            CapPermissions {
                read: true,
                write: true,
                execute: false,
                grant: true,
                revoke: true,
            },
        );
        seed_caps.push(cap);
    }

    let display = {
        let mgr = SILO_MANAGER.read();
        let silo = mgr.get(silo_id)?;
        silo.strate_label
            .as_deref()
            .map(String::from)
            .unwrap_or_else(|| alloc::format!("silo-{}", silo.id.sid))
    };
    let task_name = alloc::format!("silo-{}/strate-admin-{}", silo_id, display);
    let account = {
        let mgr = SILO_MANAGER.read();
        mgr.get(silo_id)?.memory_account.clone()
    };
    let task = crate::process::elf::load_elf_task_in_silo(
        module_data.as_slice(),
        &task_name,
        &seed_caps,
        account,
    )
    .map_err(map_elf_start_error)?;
    let task_id = task.id;

    let mut mgr = SILO_MANAGER.write();
    let seq = {
        let silo = mgr.get_mut(silo_id)?;
        silo.tasks
            .push(task_id)
            .map_err(|_| SyscallError::QueueFull)?;
        silo.state = SiloState::Running;
        silo.stats.tasks_created = silo.stats.tasks_created.wrapping_add(1);
        let seq = silo.stats.record(SiloEventKind::Started);
        let fpu_xcr0 = unsafe { (*task.fpu_state.get()).xcr0_mask };
        let effective_xcr0 = (silo.config.xcr0_mask & fpu_xcr0).max(0x3);
        task.xcr0_mask
            .store(effective_xcr0, core::sync::atomic::Ordering::Relaxed);
        // Propagate silo CPU affinity to task for scheduler placement.
        let affinity = silo.config.cpu_affinity_mask;
        if affinity != 0 {
            task.affinity_mask
                .store(affinity, core::sync::atomic::Ordering::Relaxed);
        }
        seq
    };
    mgr.map_task(task_id, silo_id);
    // Never hold the silo lock across add_task (it takes the scheduler lock):
    // finish the registry update, release, then publish.
    drop(mgr);
    push_event(SiloEvent {
        silo_id: silo_id.into(),
        seq,
        kind: SiloEventKind::Started,
        data0: 0,
        data1: 0,
        tick: crate::process::scheduler::ticks(),
    });
    crate::process::add_task(task);
    pending.committed = true;
    Ok(silo_id)
}

/// Performs the resolve selector to silo id operation.
fn resolve_selector_to_silo_id(selector: &str, mgr: &SiloManager) -> Result<u32, SyscallError> {
    if let Ok(id) = selector.parse::<u32>() {
        if mgr.silos.contains_key(&id) {
            return Ok(id);
        }
        return Err(SyscallError::NotFound);
    }
    let mut found: Option<u32> = None;
    for s in mgr.silos.values() {
        if s.strate_label.as_deref() == Some(selector) {
            if found.is_some() {
                return Err(SyscallError::InvalidArgument);
            }
            found = Some(s.id.sid);
        }
    }
    found.ok_or(SyscallError::NotFound)
}

/// Performs the kernel stop silo operation.
pub fn kernel_stop_silo(selector: &str, force_kill: bool) -> Result<u32, SyscallError> {
    let silo_id = {
        let mgr = SILO_MANAGER.read();
        resolve_selector_to_silo_id(selector, &mgr)?
    };
    let tasks = stop_or_kill_silo_by_id(silo_id, force_kill, false)?;
    request_silo_task_termination(&tasks, force_kill);
    Ok(silo_id)
}

/// Performs the kernel start silo operation.
pub fn kernel_start_silo(selector: &str) -> Result<u32, SyscallError> {
    let silo_id = {
        let mgr = SILO_MANAGER.read();
        resolve_selector_to_silo_id(selector, &mgr)?
    };
    let _ = start_silo_by_id(silo_id, None)?;
    Ok(silo_id)
}

/// Performs the kernel destroy silo operation.
pub fn kernel_destroy_silo(selector: &str) -> Result<u32, SyscallError> {
    let (silo_id, module_id) = {
        let mut mgr = SILO_MANAGER.write();
        let silo_id = resolve_selector_to_silo_id(selector, &mgr)?;
        let module_id = {
            let silo = mgr.get(silo_id)?;
            if !silo.tasks.is_empty() {
                return Err(SyscallError::InvalidArgument);
            }
            match silo.state {
                SiloState::Stopped | SiloState::Created | SiloState::Ready | SiloState::Crashed => {
                }
                _ => return Err(SyscallError::InvalidArgument),
            }
            silo.module_id
        };
        let _ = mgr.silos.remove(&silo_id);
        // Never recycle a SID: stale capabilities store only the SID and
        // would otherwise authorize a future silo with the same number.
        let _ = mgr.retired_sids.insert(silo_id);
        (silo_id, module_id)
    };
    if let Some(mid) = module_id {
        // The silo owned one attachment. Capability-owned images stay
        // registered; auto-released ones disappear with this last reference.
        detach_module(mid);
    }
    Ok(silo_id)
}

/// Performs the kernel rename silo label operation.
pub fn kernel_rename_silo_label(selector: &str, new_label: &str) -> Result<u32, SyscallError> {
    if !is_valid_label(new_label) {
        return Err(SyscallError::InvalidArgument);
    }
    let mut mgr = SILO_MANAGER.write();
    let silo_id = resolve_selector_to_silo_id(selector, &mgr)?;
    if mgr
        .silos
        .values()
        .any(|s| s.id.sid != silo_id && s.strate_label.as_deref() == Some(new_label))
    {
        return Err(SyscallError::AlreadyExists);
    }
    let silo = mgr.get_mut(silo_id)?;
    match silo.state {
        SiloState::Stopped | SiloState::Created | SiloState::Ready | SiloState::Crashed => {
            silo.strate_label = Some(Arc::from(new_label));
            Ok(silo_id)
        }
        _ => Err(SyscallError::InvalidArgument),
    }
}

/// Performs the register boot strate task operation.
pub fn register_boot_strate_task(task_id: TaskId, label: &str) -> Result<u32, SyscallError> {
    BOOT_REG_IN_PROGRESS.store(true, Ordering::Relaxed);
    let result = (|| -> Result<u32, SyscallError> {
        let sanitized = sanitize_label(label);
        let mgr = SILO_MANAGER.read();
        let mut sid = 1u32;
        while mgr.silos.contains_key(&sid) || mgr.retired_sids.contains(&sid) {
            sid = sid.checked_add(1).ok_or(SyscallError::OutOfMemory)?;
        }
        if mgr
            .silos
            .values()
            .any(|s| s.strate_label.as_deref() == Some(sanitized.as_str()))
        {
            return Err(SyscallError::AlreadyExists);
        }
        drop(mgr);

        let id = SiloId::new(sid);
        let silo = Silo {
            id,
            name: Arc::from(alloc::format!("silo-{}", id.sid)),
            strate_label: Some(Arc::from(sanitized)),
            state: SiloState::Running,
            config: SiloConfig {
                sid: id.sid,
                mode: 0o777,
                family: StrateFamily::SYS as u8,
                ..SiloConfig::default()
            },
            mode: OctalMode::from_octal(0o777),
            family: StrateFamily::SYS,
            memory_account: Arc::new(SiloMemoryAccount::new(0)),
            flags: 0,
            module_id: None,
            tasks: {
                let mut v = HVec::new();
                let _ = v.push(task_id);
                v
            },
            granted_caps: HVec::new(),
            granted_resources: HVec::new(),
            unveil_rules: HVec::new(),
            sandboxed: false,
            // One task is already registered above.
            stats: SiloStats {
                tasks_created: 1,
                ..SiloStats::default()
            },
            output_buf: None,
            stop_deadline: None,
            stop_timed_out: false,
        };

        let task = crate::process::get_task_by_id(task_id).ok_or(SyscallError::NotFound)?;
        let address_space = task.process.address_space_arc();

        let mut mgr = SILO_MANAGER.write();
        if mgr.silos.contains_key(&id.sid) {
            return Err(SyscallError::Again);
        }
        if mgr
            .silos
            .values()
            .any(|s| s.strate_label.as_deref() == silo.strate_label.as_deref())
        {
            return Err(SyscallError::AlreadyExists);
        }
        if !address_space.is_kernel() {
            address_space.bind_silo_memory_account(silo.memory_account.clone())?;
        }
        mgr.silos.insert(id.sid, Box::new(silo));
        drop(mgr);
        Ok(id.sid)
    })();
    BOOT_REG_IN_PROGRESS.store(false, Ordering::Relaxed);
    result
}

/// Returns true while boot-time silo registration critical path is executing.
pub fn debug_boot_reg_active() -> bool {
    BOOT_REG_IN_PROGRESS.load(Ordering::Relaxed)
}

/// Performs the resolve module handle operation.
fn resolve_module_handle(handle: u64, required: CapPermissions) -> Result<u64, SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    let cap_id = CapId::from_raw(handle);
    let cap = task
        .process
        .capability(cap_id)
        .ok_or(SyscallError::BadHandle)?;

    if cap.resource_type != ResourceType::Module {
        return Err(SyscallError::BadHandle);
    }

    if (!required.read || cap.permissions.read)
        && (!required.write || cap.permissions.write)
        && (!required.execute || cap.permissions.execute)
        && (!required.grant || cap.permissions.grant)
        && (!required.revoke || cap.permissions.revoke)
    {
        Ok(cap.resource as u64)
    } else {
        Err(SyscallError::PermissionDenied)
    }
}

/// Grant the Silo Admin capability to a task (bootstrapping).
///
/// This should be called only for the initial admin task (e.g. "init").
pub fn create_silo_admin_capability() -> Capability {
    get_capability_manager().create_capability(
        ResourceType::Silo,
        SILO_ADMIN_RESOURCE,
        CapPermissions::all(),
    )
}

pub fn grant_silo_admin_to_task(task: &alloc::sync::Arc<Task>) -> CapId {
    let cap = create_silo_admin_capability();
    task.process.capabilities.lock().insert(cap)
}

// ============================================================================
// Module syscalls (temporary blob loader)
// ============================================================================

/// Performs the sys module load operation.
pub fn sys_module_load(fd_or_ptr: u64, len: u64) -> Result<u64, SyscallError> {
    // Module loading is currently restricted to admin.
    require_silo_admin()?;

    // Transitional path: if len != 0, treat arg1 as a userspace blob pointer.
    if len != 0 {
        let len = len as usize;
        if len == 0 || len > MAX_MODULE_BLOB_LEN {
            return Err(SyscallError::InvalidArgument);
        }

        if len <= 4096 {
            let user = UserSliceRead::new(fd_or_ptr, len)?;
            if matches!(user.read_u8(0), Ok(b'/')) {
                let path_buf = user.read_to_vec();
                let path =
                    core::str::from_utf8(&path_buf).map_err(|_| SyscallError::InvalidArgument)?;
                let data = crate::vfs::get_initfs_file_bytes(path).ok_or_else(|| {
                    log::warn!("module_load: initfs path not found: '{}'", path);
                    SyscallError::NotFound
                })?;
                let (module_data, header) = prepare_static_module(data)?;
                let mut registry = MODULE_REGISTRY.lock();
                let id = registry.insert_prepared(module_data, header, false)?;
                drop(registry);

                let cap = get_capability_manager().create_capability(
                    ResourceType::Module,
                    id as usize,
                    CapPermissions::all(),
                );

                let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
                let cap_id = task.process.capabilities.lock().insert(cap);
                return Ok(cap_id.as_u64());
            }
        }

        let user = UserSliceRead::new(fd_or_ptr, len)?;
        let data = user.read_to_vec();
        if data.len() >= 4 {
            log::debug!(
                "module_load: len={} magic={:02x}{:02x}{:02x}{:02x}",
                data.len(),
                data[0],
                data[1],
                data[2],
                data[3]
            );
        } else {
            log::debug!("module_load: len={} (too small)", data.len());
        }

        let (module_data, header) = prepare_owned_module(data)?;
        let id = {
            let mut registry = MODULE_REGISTRY.lock();
            registry.insert_prepared(module_data, header, false)?
        };

        let cap = get_capability_manager().create_capability(
            ResourceType::Module,
            id as usize,
            CapPermissions::all(),
        );

        let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
        let cap_id = task.process.capabilities.lock().insert(cap);

        return Ok(cap_id.as_u64());
    }

    // TODO: Load from a file handle (fd) via VFS once the path exists.
    // For now, interpret `fd_or_ptr` as either:
    // - a File handle (read all), or
    // - an IPC port handle that streams the module bytes.
    //
    // Stream protocol:
    // - msg_type = IPC_STREAM_DATA, flags = payload length (0..48)
    // - msg_type = IPC_STREAM_EOF (or DATA with flags=0) ends the stream
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    let required = CapPermissions {
        read: true,
        write: false,
        execute: false,
        grant: false,
        revoke: false,
    };
    let cap = task
        .process
        .capability_with_permissions(CapId::from_raw(fd_or_ptr), required)
        .ok_or(SyscallError::PermissionDenied)?;
    let data = match cap.resource_type {
        ResourceType::File => {
            let fd = u32::try_from(cap.resource).map_err(|_| SyscallError::BadHandle)?;
            crate::vfs::read_all(fd)?
        }
        ResourceType::IpcPort => {
            let port_id = PortId::from_u64(cap.resource as u64);
            let port = port::get_port(port_id).ok_or(SyscallError::BadHandle)?;
            read_module_stream_from_port(&port)?
        }
        _ => return Err(SyscallError::BadHandle),
    };
    if data.len() > MAX_MODULE_BLOB_LEN {
        return Err(SyscallError::InvalidArgument);
    }

    let (module_data, header) = prepare_owned_module(data)?;
    let id = {
        let mut registry = MODULE_REGISTRY.lock();
        registry.insert_prepared(module_data, header, false)?
    };

    let cap = get_capability_manager().create_capability(
        ResourceType::Module,
        id as usize,
        CapPermissions::all(),
    );

    let cap_id = task.process.capabilities.lock().insert(cap);

    Ok(cap_id.as_u64())
}

/// Performs the sys module unload operation.
pub fn sys_module_unload(handle: u64) -> Result<u64, SyscallError> {
    require_silo_admin()?;
    let required = CapPermissions {
        read: false,
        write: false,
        execute: false,
        grant: false,
        revoke: true,
    };
    let module_id = resolve_module_handle(handle, required)?;
    let removed = {
        let mut registry = MODULE_REGISTRY.lock();
        // A module still attached to a silo is in use: the silo keeps the
        // image alive even if the capability goes away.
        if registry.attachment_count(module_id).unwrap_or(0) != 0 {
            return Err(SyscallError::Busy);
        }
        registry.remove(module_id)
    };
    // Drop the image (module data deallocation) outside the registry lock.
    drop(removed);
    Ok(0)
}

/// Performs the sys module get symbol operation.
pub fn sys_module_get_symbol(handle: u64, _ordinal: u64) -> Result<u64, SyscallError> {
    let required = CapPermissions {
        read: true,
        write: false,
        execute: false,
        grant: false,
        revoke: false,
    };
    let module_id = resolve_module_handle(handle, required)?;
    let registry = MODULE_REGISTRY.lock();
    let module = registry.get(module_id).ok_or(SyscallError::BadHandle)?;

    // The export table format is a simple array of u64 RVAs indexed by ordinal.
    resolve_export_offset(module, _ordinal)
}

/// Performs the sys module query operation.
pub fn sys_module_query(handle: u64, out_ptr: u64) -> Result<u64, SyscallError> {
    let required = CapPermissions {
        read: true,
        write: false,
        execute: false,
        grant: false,
        revoke: false,
    };
    let module_id = resolve_module_handle(handle, required)?;
    if out_ptr == 0 {
        return Err(SyscallError::Fault);
    }

    let info = {
        // Hold the registry lock only while reading metadata: user memory
        // must never be touched under a spinlock (a fault there would leave
        // the lock permanently taken when the task is killed).
        let registry = MODULE_REGISTRY.lock();
        let module = registry.get(module_id).ok_or(SyscallError::BadHandle)?;

        let (format, flags, version, cpu_arch, code_size, data_size, bss_size, entry_point) =
            if let Some(header) = module.header {
                (
                    1u32,
                    header.flags,
                    header.version,
                    header.cpu_arch,
                    header.code_size,
                    header.data_size,
                    header.bss_size,
                    header.entry_point,
                )
            } else {
                (0u32, 0u32, 0u16, 0u8, 0u64, 0u64, 0u64, 0u64)
            };

        // SAFETY: ModuleInfo only contains integer fields, for which all bit
        // patterns are valid. Zeroing first also initializes the padding so
        // no uninitialized kernel stack bytes reach userspace.
        let mut info: ModuleInfo = unsafe { core::mem::zeroed() };
        info.id = module.id;
        info.format = format;
        info.flags = flags;
        info.version = version;
        info.cpu_arch = cpu_arch;
        info.reserved = 0;
        info.code_size = code_size;
        info.data_size = data_size;
        info.bss_size = bss_size;
        info.entry_point = entry_point;
        info.total_size = module.data.len() as u64;
        info
    };

    const INFO_SIZE: usize = core::mem::size_of::<ModuleInfo>();
    let user = UserSliceWrite::new(out_ptr, INFO_SIZE)?;
    // SAFETY: INFO_SIZE matches the struct, and its padding is initialized.
    let src = unsafe { core::slice::from_raw_parts(&info as *const ModuleInfo as *const u8, INFO_SIZE) };
    user.copy_from(src);
    Ok(0)
}

// ============================================================================
// Syscall handlers (kernel entry points)
// ============================================================================

/// Performs the sys silo create operation.
pub fn sys_silo_create(config_ptr: u64) -> Result<u64, SyscallError> {
    enforce_control_for_current_task(ControlMode::SPAWN)?;
    require_silo_admin()?;
    let config = read_user_config(config_ptr)?;
    config.validate()?;

    let mut mgr = SILO_MANAGER.write();
    let id = mgr.create_silo(&config)?;
    drop(mgr);

    let cap = get_capability_manager().create_capability(
        ResourceType::Silo,
        id.sid as usize,
        CapPermissions::all(),
    );

    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    let cap_id = task.process.capabilities.lock().insert(cap);

    Ok(cap_id.as_u64())
}

/// Performs the sys silo config operation.
pub fn sys_silo_config(handle: u64, res_ptr: u64) -> Result<u64, SyscallError> {
    enforce_control_for_current_task(ControlMode::SPAWN)?;
    require_silo_admin()?;
    let config = read_user_config(res_ptr)?;
    config.validate()?;
    let family = decode_family(config.family)?;
    let requested_mode = OctalMode::from_octal(config.mode);

    let mut granted_caps = HVec::<u64, 64>::new();
    let mut granted_resources = HVec::<GrantedResource, 32>::new();
    if config.caps_len > 0 {
        let caps_list = read_caps_list(config.caps_ptr, config.caps_len)?;
        let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;

        for cap_handle in caps_list {
            let cap = task
                .process
                .capability(CapId::from_raw(cap_handle))
                .ok_or(SyscallError::BadHandle)?;
            if !cap.permissions.grant {
                return Err(SyscallError::PermissionDenied);
            }
            if !is_delegated_resource(cap.resource_type) {
                return Err(SyscallError::InvalidArgument);
            }
            // Mode ceiling: the target silo's requested mode must include
            // the digit required by this capability class (see
            // `enforce_mode_ceiling` for the ResourceType -> bit table).
            enforce_mode_ceiling(&requested_mode, cap.resource_type)?;
            if !granted_caps.contains(&cap_handle) {
                if let Err(cap) = granted_caps.push(cap_handle) {
                    log::warn!(
                        "[silo] granted_caps full (capacity=64), cap {} dropped",
                        cap
                    );
                }
            }
            add_or_merge_granted_resource(
                &mut granted_resources,
                GrantedResource {
                    resource_type: cap.resource_type,
                    resource: cap.resource,
                    permissions: cap.permissions,
                },
            )?;
        }
    }

    let sid = resolve_silo_handle(handle, CapPermissions::read_write())?;
    let mut mgr = SILO_MANAGER.write();
    let silo = mgr.get_mut(sid as u32)?;

    kernel_check_spawn_invariants(&silo.id, &requested_mode)?;
    if silo.sandboxed && !requested_mode.is_subset_of(&silo.mode) {
        return Err(SyscallError::PermissionDenied);
    }
    if silo.sandboxed && !requested_mode.registry.is_empty() {
        return Err(SyscallError::PermissionDenied);
    }
    // Sandbox promises no further capability grants: refuse to inject a new
    // grant list behind the sandboxed task's back.
    if silo.sandboxed && (!granted_caps.is_empty() || !granted_resources.is_empty()) {
        return Err(SyscallError::PermissionDenied);
    }

    // XCR0 is a kernel-computed derived value: never trust the
    // user-supplied field (kernel_spawn_strate already derives it).
    let mut config = config;
    config.xcr0_mask = compute_silo_xcr0(&config);

    silo.memory_account.set_max(config.mem_max)?;
    silo.config = config;
    silo.mode = requested_mode;
    silo.family = family;
    silo.flags = config.flags as u32;
    silo.granted_caps = granted_caps;
    silo.granted_resources = granted_resources;
    // Publish the update after releasing the registry lock: the two locks
    // are never held together.
    let mode_raw = silo.config.mode as u64;
    let caps_count = silo.granted_caps.len() as u64;
    let seq = silo.stats.record(SiloEventKind::Updated);
    drop(mgr);
    push_event(SiloEvent {
        silo_id: sid as u64,
        seq,
        kind: SiloEventKind::Updated,
        data0: mode_raw,
        data1: caps_count,
        tick: crate::process::scheduler::ticks(),
    });
    Ok(0)
}

/// Performs the sys silo attach module operation.
pub fn sys_silo_attach_module(handle: u64, module_handle: u64) -> Result<u64, SyscallError> {
    enforce_control_for_current_task(ControlMode::SPAWN)?;
    require_silo_admin()?;
    let silo_id = resolve_silo_handle(handle, CapPermissions::read_write())?;

    let required = CapPermissions {
        read: true,
        write: false,
        execute: false,
        grant: false,
        revoke: false,
    };
    let module_id = resolve_module_handle(module_handle, required)?;

    let mut mgr = SILO_MANAGER.write();
    let removed = {
        let silo = mgr.get_mut(silo_id)?;
        let make_ready = match silo.state {
            SiloState::Created | SiloState::Stopped | SiloState::Ready => true,
            SiloState::Running | SiloState::Paused => false,
            _ => return Err(SyscallError::InvalidArgument),
        };
        let old_module = silo.module_id;
        let removed = if old_module == Some(module_id) {
            // Re-attaching the same image keeps the single attachment.
            None
        } else {
            // SILO_MANAGER -> MODULE_REGISTRY is the documented order.
            let mut registry = MODULE_REGISTRY.lock();
            if !registry.attach(module_id) {
                return Err(SyscallError::BadHandle);
            }
            old_module.and_then(|old| registry.detach(old))
        };
        silo.module_id = Some(module_id);
        if make_ready {
            silo.state = SiloState::Ready;
        }
        removed
    };
    drop(mgr);
    // Deallocate the replaced image outside both locks.
    drop(removed);
    Ok(0)
}

/// Starts silo by id.
fn start_silo_by_id(silo_id: u32, instance_name: Option<&str>) -> Result<u64, SyscallError> {
    let (
        module_id,
        granted_caps,
        granted_resources,
        silo_flags,
        previous_state,
        can_start,
        within_task_limit,
        silo_name,
        silo_label,
    ) = {
        let mut mgr = SILO_MANAGER.write();
        let silo = mgr.get_mut(silo_id)?;
        let previous_state = silo.state;
        let can_start = matches!(
            previous_state,
            SiloState::Ready | SiloState::Stopped | SiloState::Running
        );
        let within_task_limit = match silo.config.max_tasks {
            0 => !silo.tasks.is_full(), // bounded by kernel membership storage
            max => !silo.tasks.is_full() && silo.tasks.len() < max as usize,
        };
        let module_id = silo.module_id;
        let granted_caps = silo.granted_caps.clone();
        let granted_resources = silo.granted_resources.clone();
        let silo_flags = silo.config.flags;
        let silo_name = silo.name.clone();
        let silo_label = silo.strate_label.clone();
        if can_start && within_task_limit {
            silo.state = SiloState::Loading;
        }
        (
            module_id,
            granted_caps,
            granted_resources,
            silo_flags,
            previous_state,
            can_start,
            within_task_limit,
            silo_name,
            silo_label,
        )
    };

    if !can_start {
        return Err(SyscallError::InvalidArgument);
    }
    if !within_task_limit {
        return Err(SyscallError::QueueFull);
    }

    let rollback_loading = |state: SiloState| {
        let mut mgr = SILO_MANAGER.write();
        if let Ok(silo) = mgr.get_mut(silo_id) {
            if matches!(silo.state, SiloState::Loading) {
                silo.state = if state == SiloState::Running && silo.tasks.is_empty() {
                    SiloState::Stopped
                } else {
                    state
                };
            }
        }
    };

    let module_id = match module_id {
        Some(id) => id,
        None => {
            rollback_loading(previous_state);
            return Err(SyscallError::InvalidArgument);
        }
    };

    let mut seed_caps = {
        let task = match current_task_clone() {
            Some(t) => t,
            None => {
                rollback_loading(previous_state);
                return Err(SyscallError::PermissionDenied);
            }
        };
        let mut out = Vec::with_capacity(granted_caps.len());
        for handle in granted_caps {
            // Enforce: caller must currently hold the capability.
            if !silo_has_capability(&task, handle) {
                rollback_loading(previous_state);
                return Err(SyscallError::PermissionDenied);
            }
            let dup = {
                let mut caps = task.process.capabilities.lock();
                caps.duplicate(CapId::from_raw(handle))
            };
            let Some(dup) = dup else {
                rollback_loading(previous_state);
                return Err(SyscallError::PermissionDenied);
            };
            // Capability-confusion guard: granted_caps stores raw handle
            // slots recorded when the silo was configured (possibly by a
            // different process). Slot numbers are per-process: the starter
            // could hold an unrelated capability at the same slot. Verify
            // the duplicated capability actually matches a resource that
            // was explicitly granted to this silo before seeding it.
            let authorized = granted_resources
                .iter()
                .any(|g| g.resource_type == dup.resource_type && g.resource == dup.resource);
            if !authorized {
                log::warn!(
                    "[silo] start sid={}: cap handle {} does not match any \
                     granted resource (type={:?}, resource={:#x}) - denied",
                    silo_id,
                    handle,
                    dup.resource_type,
                    dup.resource
                );
                rollback_loading(previous_state);
                return Err(SyscallError::PermissionDenied);
            }
            out.push(dup);
        }
        out
    };
    if silo_flags & SILO_FLAG_ADMIN != 0 {
        seed_caps.push(create_silo_admin_capability());
    }

    let display =
        instance_name.unwrap_or_else(|| silo_label.as_deref().unwrap_or(silo_name.as_ref()));
    let task_name_owned = if silo_flags & SILO_FLAG_ADMIN != 0 {
        alloc::format!("silo-{}/strate-admin-{}", silo_id, display)
    } else {
        alloc::format!("silo-{}/strate-{}", silo_id, display)
    };
    let task_name = task_name_owned;

    let module_data = {
        let registry = MODULE_REGISTRY.lock();
        match registry.get(module_id) {
            Some(module) => module.data.clone(),
            None => {
                rollback_loading(previous_state);
                return Err(SyscallError::BadHandle);
            }
        }
    };

    let account = {
        let mgr = SILO_MANAGER.read();
        mgr.get(silo_id)?.memory_account.clone()
    };
    let load_result = crate::process::elf::load_elf_task_in_silo(
        module_data.as_slice(),
        &task_name,
        &seed_caps,
        account,
    )
    .map_err(|err| {
        log::warn!(
            "silo_start: sid={} module={} task='{}' load failed: {}",
            silo_id,
            module_id,
            task_name,
            err
        );
        map_elf_start_error(err)
    });

    let task = match load_result {
        Ok(task) => task,
        Err(e) => {
            rollback_loading(previous_state);
            return Err(e);
        }
    };
    let task_id = task.id;
    let task_pid = task.pid;

    // Give the silo an EOF stdin so that any read(0, …) returns 0 immediately
    // instead of EBADF (which can cause busy-loops) or blocking on the
    // keyboard (which would steal input from the foreground shell).
    let bg_stdin = crate::vfs::create_background_stdin();
    let fd_table = unsafe { &mut *task.process.fd_table.get() };
    fd_table.insert_at(crate::vfs::STDIN, bg_stdin);

    let mut mgr = SILO_MANAGER.write();
    let seq = {
        let silo = match mgr.get_mut(silo_id) {
            Ok(silo) => silo,
            Err(e) => {
                return Err(e);
            }
        };
        // Configuration may have reduced max_tasks while the image loaded.
        if silo.tasks.is_full()
            || (silo.config.max_tasks != 0 && silo.tasks.len() >= silo.config.max_tasks as usize)
        {
            drop(mgr);
            rollback_loading(previous_state);
            return Err(SyscallError::QueueFull);
        }
        silo.tasks
            .push(task_id)
            .map_err(|_| SyscallError::QueueFull)?;
        silo.state = SiloState::Running;
        silo.stats.tasks_created = silo.stats.tasks_created.wrapping_add(1);
        let seq = silo.stats.record(SiloEventKind::Started);
        let fpu_xcr0 = unsafe { (*task.fpu_state.get()).xcr0_mask };
        let effective_xcr0 = (silo.config.xcr0_mask & fpu_xcr0).max(0x3);
        task.xcr0_mask
            .store(effective_xcr0, core::sync::atomic::Ordering::Relaxed);
        // Propagate silo CPU affinity to task for scheduler placement.
        let affinity = silo.config.cpu_affinity_mask;
        if affinity != 0 {
            task.affinity_mask
                .store(affinity, core::sync::atomic::Ordering::Relaxed);
        }
        seq
    };
    mgr.map_task(task_id, silo_id);
    // Never hold the silo lock across add_task (it takes the scheduler lock):
    // finish the registry update, release, then publish.
    drop(mgr);
    push_event(SiloEvent {
        silo_id: silo_id.into(),
        seq,
        kind: SiloEventKind::Started,
        data0: 0,
        data1: 0,
        tick: crate::process::scheduler::ticks(),
    });
    crate::process::add_task(task);
    Ok(task_pid as u64)
}

/// Performs the sys silo start operation.
pub fn sys_silo_start(handle: u64) -> Result<u64, SyscallError> {
    enforce_control_for_current_task(ControlMode::SPAWN)?;
    require_silo_admin()?;
    let required = CapPermissions {
        read: false,
        write: false,
        execute: true,
        grant: false,
        revoke: false,
    };
    let silo_id = resolve_silo_handle(handle, required)?;
    start_silo_by_id(silo_id, None)
}

/// Named launch for init; the legacy one-argument start syscall is unchanged.
pub fn sys_silo_start_named(
    handle: u64,
    name_ptr: u64,
    name_len: u64,
) -> Result<u64, SyscallError> {
    if name_len == 0 {
        return sys_silo_start(handle);
    }
    enforce_control_for_current_task(ControlMode::SPAWN)?;
    require_silo_admin()?;
    if name_len > 64 {
        return Err(SyscallError::InvalidArgument);
    }
    let bytes = UserSliceRead::new(name_ptr, name_len as usize)?.read_to_vec();
    let name = core::str::from_utf8(&bytes).map_err(|_| SyscallError::InvalidArgument)?;
    if !is_valid_label(name) {
        return Err(SyscallError::InvalidArgument);
    }
    let required = CapPermissions {
        read: false,
        write: false,
        execute: true,
        grant: false,
        revoke: false,
    };
    let sid = resolve_silo_handle(handle, required)?;
    start_silo_by_id(sid, Some(name))
}

/// Best-effort cleanup hook called by the scheduler when a task terminates.
///
/// Ensures `task_to_silo` mappings are removed even for normal exits and
/// transitions a running/paused/stopping silo to `Stopped` when its last task
/// is gone. A silo whose graceful-stop deadline expired is `Crashed` in the
/// meantime and settles to `Stopped` here as well.
pub fn on_task_terminated(task_id: TaskId) {
    let stopped_silo = {
        let mut mgr = SILO_MANAGER.write();
        let silo_id = match mgr.silo_for_task(task_id) {
            Some(id) => id,
            None => return,
        };
        mgr.unmap_task(task_id);

        let mut stopped_seq = None;
        if let Ok(silo) = mgr.get_mut(silo_id) {
            if let Some(pos) = silo.tasks.iter().position(|tid| *tid == task_id) {
                silo.tasks.swap_remove(pos);
                silo.stats.tasks_terminated = silo.stats.tasks_terminated.wrapping_add(1);
            }
            if silo.tasks.is_empty() {
                if let Some(next) = settle_on_empty(silo.state, silo.stop_timed_out) {
                    silo.state = next;
                    silo.stop_deadline = None;
                    silo.stop_timed_out = false;
                    stopped_seq = Some(silo.stats.record(SiloEventKind::Stopped));
                }
            }
        }
        // The guard is released before the event push: SILO_MANAGER and
        // SILO_EVENTS are never held together.
        stopped_seq.map(|seq| (silo_id, seq))
    };

    if let Some((silo_id, seq)) = stopped_silo {
        push_event(SiloEvent {
            silo_id: silo_id.into(),
            seq,
            kind: SiloEventKind::Stopped,
            data0: 0,
            data1: 0,
            tick: crate::process::scheduler::ticks(),
        });
    }
}

/// Stops or kill silo by id.
///
/// A graceful stop (`force_kill == false`) moves the silo to `Stopping` and
/// arms [`Silo::stop_deadline`] once; [`tick_sweep`] force-kills whatever is
/// still alive at the deadline. A forced stop clears the deadline and kills
/// immediately.
fn stop_or_kill_silo_by_id(
    silo_id: u32,
    force_kill: bool,
    require_running: bool,
) -> Result<HVec<TaskId, 64>, SyscallError> {
    let now = crate::process::scheduler::ticks();
    let (tasks, kill_seq) = {
        let mut mgr = SILO_MANAGER.write();
        let silo = mgr.get_mut(silo_id)?;
        let tasks = match silo.state {
            SiloState::Running | SiloState::Paused | SiloState::Stopping | SiloState::Crashed => {
                // Membership survives until the scheduler's termination callback.
                // It remains available to security checks and memory cleanup.
                silo.state = if silo.tasks.is_empty() {
                    SiloState::Stopped
                } else {
                    SiloState::Stopping
                };
                if silo.state == SiloState::Stopping {
                    if force_kill {
                        // Forced kills terminate immediately: no grace period.
                        silo.stop_deadline = None;
                    } else if silo.stop_deadline.is_none() {
                        // Arm once: repeated SIGTERM requests do not extend
                        // the deadline.
                        silo.stop_deadline = Some(stop_grace_deadline(now));
                    }
                } else {
                    silo.stop_deadline = None;
                    silo.stop_timed_out = false;
                }
                silo.tasks.clone()
            }
            SiloState::Created | SiloState::Ready | SiloState::Stopped if !require_running => {
                silo.stop_deadline = None;
                HVec::new()
            }
            _ => return Err(SyscallError::InvalidArgument),
        };
        let kill_seq = if force_kill {
            Some(silo.stats.record(SiloEventKind::Killed))
        } else {
            None
        };
        (tasks, kill_seq)
    };
    // Push the event only after releasing the registry lock.
    if let Some(seq) = kill_seq {
        push_event(SiloEvent {
            silo_id: silo_id.into(),
            seq,
            kind: SiloEventKind::Killed,
            data0: 0,
            data1: 0,
            tick: crate::process::scheduler::ticks(),
        });
    }
    Ok(tasks)
}

fn request_silo_task_termination(tasks: &HVec<TaskId, 64>, force_kill: bool) {
    for tid in tasks {
        if let Some(task) = crate::process::get_task_by_id(*tid) {
            if force_kill || task.is_kernel() {
                crate::process::kill_task(*tid);
            } else {
                // Allow user handlers to release their resources. A blocked or
                // ignored SIGTERM keeps the silo Stopping until a force kill.
                let _ = crate::process::send_signal(*tid, crate::process::Signal::SIGTERM);
            }
        }
    }
}

/// Periodic sweep enforcing graceful-stop deadlines.
///
/// Called once per timer tick from deferred work, next to
/// `silo_cpu::tick_sweep`. A silo that stays `Stopping` past
/// [`STOP_GRACE_TIMEOUT_SECS`] is escalated:
///
/// - its remaining tasks are force-killed (`Killed` event, `data1` carries
///   the grace period in seconds);
/// - it becomes `Crashed` until the termination callback reaps the last task,
///   then settles to `Stopped` (`Stopped` event).
///
/// A silo whose tasks are already gone at the deadline goes straight to
/// `Stopped`. Deadlines are cleared whenever the silo leaves `Stopping`, so
/// stale entries are ignored defensively.
///
/// One silo is handled per iteration so nothing allocates while
/// `SILO_MANAGER` is held; kills happen after the lock is released.
pub fn tick_sweep() {
    loop {
        let now = crate::process::scheduler::ticks();
        let expired = {
            // Deferred work can run at a point where the current CPU already
            // holds SILO_MANAGER (e.g. vmalloc from inside a silo-locked
            // allocation): never block there, a later tick catches up.
            let mut mgr = match SILO_MANAGER.try_write() {
                Some(mgr) => mgr,
                None => return,
            };
            let mut expired: Option<(u32, HVec<TaskId, 64>, SiloEventKind, u64)> = None;
            for (silo_id, silo) in mgr.silos.iter_mut() {
                let Some(deadline) = silo.stop_deadline else {
                    continue;
                };
                if now < deadline {
                    continue;
                }
                silo.stop_deadline = None;
                if silo.state != SiloState::Stopping {
                    continue;
                }
                if silo.tasks.is_empty() {
                    silo.state = SiloState::Stopped;
                    let seq = silo.stats.record(SiloEventKind::Stopped);
                    expired = Some((*silo_id, HVec::new(), SiloEventKind::Stopped, seq));
                } else {
                    // Escalate: the graceful signal was not honoured in
                    // time. `on_task_terminated` settles Crashed -> Stopped
                    // once the last task is reaped.
                    silo.stop_timed_out = true;
                    silo.state = SiloState::Crashed;
                    let seq = silo.stats.record(SiloEventKind::Killed);
                    expired = Some((*silo_id, silo.tasks.clone(), SiloEventKind::Killed, seq));
                }
                break;
            }
            expired
        };
        let Some((silo_id, tasks, kind, seq)) = expired else {
            return;
        };
        push_event(SiloEvent {
            silo_id: silo_id.into(),
            seq,
            kind,
            data0: 0,
            data1: if kind == SiloEventKind::Stopped {
                0
            } else {
                STOP_GRACE_TIMEOUT_SECS
            },
            tick: now,
        });
        if kind == SiloEventKind::Stopped {
            continue;
        }
        // Force-kill outside SILO_MANAGER. The current task is killed last:
        // its kill context-switches away and never returns, so everything
        // else must be handled first. The deferred-work re-entrance guard is
        // released around that final kill for the same reason.
        let current = crate::process::current_task_id();
        for tid in tasks.iter().filter(|tid| Some(**tid) != current) {
            crate::process::kill_task(*tid);
        }
        if let Some(cur) = current {
            if tasks.iter().any(|tid| *tid == cur) {
                let guard = crate::process::scheduler::deferred_work::release_processing_guard();
                crate::process::kill_task(cur);
                crate::process::scheduler::deferred_work::restore_processing_guard(guard);
            }
        }
    }
}

/// Admit descendants before publication, preserving silo limits and affinity.
/// Keeping the registry lock through publication prevents stop racing admission.
///
/// # Why the write lock spans `add_task_with_parent`
///
/// This is the one deliberate exception to "never hold a silo lock across
/// scheduler calls". Releasing the guard between the membership push and
/// publication would let a concurrent stop observe the child in `tasks`,
/// mark it dead, and then have `add_task_on_cpu` unconditionally reset it to
/// `Ready` when it is published - a stopped silo would gain a runnable task.
/// The lock order used here (`SILO_MANAGER -> scheduler`) is the documented
/// allowed order; scheduler paths never take `SILO_MANAGER` while holding a
/// scheduler lock (they use `try_read` after release), so this cannot
/// deadlock. Nothing here is made worse by the RwLock conversion: it is the
/// same critical section as before.
pub(crate) fn add_child_task_to_silo(parent: TaskId, child: Arc<Task>) -> Result<(), SyscallError> {
    let mut mgr = SILO_MANAGER.write();
    if let Some(sid) = mgr.silo_for_task(parent) {
        let silo = mgr.get_mut(sid)?;
        if silo.state != SiloState::Running {
            return Err(SyscallError::PermissionDenied);
        }
        if silo.tasks.is_full()
            || (silo.config.max_tasks != 0 && silo.tasks.len() >= silo.config.max_tasks as usize)
        {
            return Err(SyscallError::QueueFull);
        }
        child
            .process
            .address_space_arc()
            .bind_silo_memory_account(silo.memory_account.clone())?;
        if silo.config.cpu_affinity_mask != 0 {
            child
                .affinity_mask
                .store(silo.config.cpu_affinity_mask, Ordering::Relaxed);
        }
        silo.tasks
            .push(child.id)
            .map_err(|_| SyscallError::QueueFull)?;
        silo.stats.tasks_created = silo.stats.tasks_created.wrapping_add(1);
        mgr.map_task(child.id, sid);
    }
    crate::process::scheduler::add_task_with_parent(child, parent);
    Ok(())
}

/// Performs the sys silo stop operation.
pub fn sys_silo_stop(handle: u64) -> Result<u64, SyscallError> {
    enforce_control_for_current_task(ControlMode::STOP)?;
    require_silo_admin()?;
    let required = CapPermissions {
        read: false,
        write: false,
        execute: true,
        grant: false,
        revoke: false,
    };
    let silo_id = resolve_silo_handle(handle, required)?;
    let tasks = stop_or_kill_silo_by_id(silo_id, false, true)?;

    request_silo_task_termination(&tasks, false);
    Ok(0)
}

/// Performs the sys silo kill operation.
pub fn sys_silo_kill(handle: u64) -> Result<u64, SyscallError> {
    enforce_control_for_current_task(ControlMode::STOP)?;
    require_silo_admin()?;
    let required = CapPermissions {
        read: false,
        write: false,
        execute: true,
        grant: false,
        revoke: false,
    };
    let silo_id = resolve_silo_handle(handle, required)?;
    let tasks = stop_or_kill_silo_by_id(silo_id, true, false)?;

    for tid in tasks {
        crate::process::kill_task(tid);
    }
    Ok(0)
}

/// Performs the silo has capability operation.
fn silo_has_capability(task: &Task, cap_id: u64) -> bool {
    task.process
        .capabilities
        .lock()
        .get(CapId::from_raw(cap_id))
        .is_some()
}

/// Returns whether delegated resource.
fn is_delegated_resource(rt: ResourceType) -> bool {
    matches!(
        rt,
        ResourceType::Nic
            | ResourceType::FileSystem
            | ResourceType::Console
            | ResourceType::Keyboard
            | ResourceType::Volume
            | ResourceType::Namespace
            | ResourceType::Device
            | ResourceType::File
            | ResourceType::IoPortRange
            | ResourceType::InterruptLine
    )
}

/// Returns whether admin task.
fn is_admin_task(task: &Task) -> bool {
    let required = CapPermissions {
        read: false,
        write: false,
        execute: false,
        grant: true,
        revoke: false,
    };
    task.process
        .capabilities
        .lock()
        .has_resource_with_permissions(ResourceType::Silo, SILO_ADMIN_RESOURCE, required)
}

/// Maps elf start error.
fn map_elf_start_error(err: &'static str) -> SyscallError {
    if err.contains("allocate")
        || err.contains("Out of memory")
        || err.contains("No virtual range")
        || err.contains("Failed to map page")
    {
        return SyscallError::OutOfMemory;
    }
    if err.contains("ELF")
        || err.contains("PT_")
        || err.contains("entry")
        || err.contains("relocation")
        || err.contains("Program header")
        || err.contains("x86_64")
        || err.contains("Unsupported")
    {
        return SyscallError::ExecFormatError;
    }
    SyscallError::InvalidArgument
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct GrantedResource {
    resource_type: ResourceType,
    resource: usize,
    permissions: CapPermissions,
}

/// Performs the merge permissions operation.
fn merge_permissions(a: CapPermissions, b: CapPermissions) -> CapPermissions {
    CapPermissions {
        read: a.read || b.read,
        write: a.write || b.write,
        execute: a.execute || b.execute,
        grant: a.grant || b.grant,
        revoke: a.revoke || b.revoke,
    }
}

/// Performs the permissions subset operation.
fn permissions_subset(requested: CapPermissions, allowed: CapPermissions) -> bool {
    (!requested.read || allowed.read)
        && (!requested.write || allowed.write)
        && (!requested.execute || allowed.execute)
        && (!requested.grant || allowed.grant)
        && (!requested.revoke || allowed.revoke)
}

/// Performs the add or merge granted resource operation.
fn add_or_merge_granted_resource(
    list: &mut HVec<GrantedResource, 32>,
    grant: GrantedResource,
) -> Result<(), SyscallError> {
    for existing in list.iter_mut() {
        if existing.resource_type == grant.resource_type && existing.resource == grant.resource {
            existing.permissions = merge_permissions(existing.permissions, grant.permissions);
            return Ok(());
        }
    }
    list.push(grant).map_err(|_| SyscallError::QueueFull)
}

/// Performs the register current task granted resource operation.
pub fn register_current_task_granted_resource(
    resource_type: ResourceType,
    resource: usize,
    permissions: CapPermissions,
) -> Result<(), SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    let mut mgr = SILO_MANAGER.write();
    let silo_id = mgr
        .silo_for_task(task.id)
        .ok_or(SyscallError::PermissionDenied)?;
    let silo = mgr.get_mut(silo_id)?;
    add_or_merge_granted_resource(
        &mut silo.granted_resources,
        GrantedResource {
            resource_type,
            resource,
            permissions,
        },
    )?;
    Ok(())
}

/// Enforce that the current task may use a delegated capability.
pub fn enforce_cap_for_current_task(handle: u64) -> Result<(), SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;

    // Admin tasks bypass delegated-cap enforcement.
    if is_admin_task(&task) {
        return Ok(());
    }

    let cap = task
        .process
        .capability(CapId::from_raw(handle))
        .ok_or(SyscallError::BadHandle)?;

    if !is_delegated_resource(cap.resource_type) {
        return Ok(());
    }

    let mgr = SILO_MANAGER.read();
    if let Some(silo_id) = mgr.silo_for_task(task.id) {
        if let Ok(silo) = mgr.get(silo_id) {
            for grant in &silo.granted_resources {
                if grant.resource_type == cap.resource_type && grant.resource == cap.resource {
                    if permissions_subset(cap.permissions, grant.permissions) {
                        return Ok(());
                    }
                    return Err(SyscallError::PermissionDenied);
                }
            }
        }
    }

    Err(SyscallError::PermissionDenied)
}

// ============================================================================
// Octal-mode enforcement
// ============================================================================
//
// The octal mode `[Control][Hardware][Registry]` is a *ceiling* on what a
// silo may do at runtime. Three helpers expose one uniform policy:
//
// - A task holding the Silo Admin capability bypasses every check
//   (`is_admin_task`). It can reconfigure any silo's mode, so the mode is not
//   a boundary for it. This is the same bypass `enforce_path_for_current_task`
//   already applies.
// - A task that belongs to no silo is DENIED. It has no mode, so no
//   privileged class is authorized; this keeps the historical behaviour of
//   `enforce_registry_bind_for_current_task`. Kernel/boot tasks that never
//   enter a silo are unaffected because they call the `kernel_*` helpers
//   directly, not these syscall-side checks. (Unveil path enforcement is a
//   separate mechanism and stays permissive for unsiloed tasks.)
// - A sandboxed silo is denied any non-empty class: the sandbox promises
//   "no new access", only already-held capability handles keep working.
// - Otherwise the required bits must be a subset of the silo's current mode.
//
// Callers must not hold `SILO_MANAGER` (these helpers take it).
fn enforce_mode_for_current_task(required: OctalMode) -> Result<(), SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    if is_admin_task(&task) {
        return Ok(());
    }
    let mgr = SILO_MANAGER.read();
    let silo_id = mgr
        .silo_for_task(task.id)
        .ok_or(SyscallError::PermissionDenied)?;
    let silo = mgr.get(silo_id)?;
    let mode = silo.mode;
    let sandboxed = silo.sandboxed;
    drop(mgr);
    if sandboxed && !required.is_empty() {
        return Err(SyscallError::PermissionDenied);
    }
    if required.is_subset_of(&mode) {
        Ok(())
    } else {
        Err(SyscallError::PermissionDenied)
    }
}

/// Require Control-digit bits (silo management) for the current task.
pub fn enforce_control_for_current_task(required: ControlMode) -> Result<(), SyscallError> {
    enforce_mode_for_current_task(OctalMode {
        control: required,
        hardware: HardwareMode::empty(),
        registry: RegistryMode::empty(),
    })
}

/// Require Hardware-digit bits (bedrock access) for the current task.
pub fn enforce_hardware_for_current_task(required: HardwareMode) -> Result<(), SyscallError> {
    enforce_mode_for_current_task(OctalMode {
        control: ControlMode::empty(),
        hardware: required,
        registry: RegistryMode::empty(),
    })
}

/// Require Registry-digit bits (Plan 9 namespace / IPC) for the current task.
pub fn enforce_registry_for_current_task(required: RegistryMode) -> Result<(), SyscallError> {
    enforce_mode_for_current_task(OctalMode {
        control: ControlMode::empty(),
        hardware: HardwareMode::empty(),
        registry: required,
    })
}

/// Performs the enforce registry bind for current task operation.
pub fn enforce_registry_bind_for_current_task() -> Result<(), SyscallError> {
    enforce_registry_for_current_task(RegistryMode::BIND)
}

/// Hardware digit required to hold a capability of this resource class.
///
/// This is the Hardware half of the mode-ceiling table (see
/// `enforce_mode_ceiling`); an empty result means the class is not governed
/// by the Hardware digit.
pub fn required_hardware_mode(rt: ResourceType) -> HardwareMode {
    match rt {
        // Raw port I/O.
        ResourceType::IoPortRange => HardwareMode::IO,
        // IRQ lines.
        ResourceType::InterruptLine => HardwareMode::INTERRUPT,
        // A device handle is programmed through its ports/MMIO.
        ResourceType::Device => HardwareMode::IO,
        // Keyboard delivery is interrupt-driven.
        ResourceType::Keyboard => HardwareMode::INTERRUPT,
        // A NIC owns DMA rings, MMIO/ports and its IRQ.
        ResourceType::Nic => HardwareMode::all(),
        // A block volume is programmed I/O plus DMA transfers.
        ResourceType::Volume => HardwareMode::IO.union(HardwareMode::DMA),
        // Sharing/mapping physical frames across silos is DMA-class access.
        ResourceType::MemoryRegion | ResourceType::AddressSpace => HardwareMode::DMA,
        _ => HardwareMode::empty(),
    }
}

/// Registry digit required to hold a capability of this resource class.
///
/// This is the Registry half of the mode-ceiling table (see
/// `enforce_mode_ceiling`); an empty result means the class is not governed
/// by the Registry digit.
pub fn required_registry_mode(rt: ResourceType) -> RegistryMode {
    match rt {
        // A namespace handle lets the holder resolve names.
        ResourceType::Namespace => RegistryMode::LOOKUP,
        // Ports and transports are the objects an IPC interceptor/middleware
        // holds: the PROXY role.
        ResourceType::IpcPort | ResourceType::IpcTransport => RegistryMode::PROXY,
        _ => RegistryMode::empty(),
    }
}

/// Enforce the octal-mode ceiling for one capability class.
///
/// Table (ResourceType -> required bit):
///
/// | ResourceType            | Hardware   | Registry |
/// |-------------------------|------------|----------|
/// | IoPortRange             | IO         | -        |
/// | InterruptLine           | INTERRUPT  | -        |
/// | Device                  | IO         | -        |
/// | Keyboard                | INTERRUPT  | -        |
/// | Nic                     | all        | -        |
/// | Volume                  | IO \| DMA  | -        |
/// | MemoryRegion            | DMA        | -        |
/// | AddressSpace            | DMA        | -        |
/// | Namespace               | -          | LOOKUP   |
/// | IpcPort / IpcTransport  | -          | PROXY    |
/// | everything else         | -          | -        |
///
/// `mode` is the mode of the silo that will hold the capability.
pub fn enforce_mode_ceiling(mode: &OctalMode, rt: ResourceType) -> Result<(), SyscallError> {
    let hardware = required_hardware_mode(rt);
    if !hardware.is_empty() && !mode.hardware.contains(hardware) {
        return Err(SyscallError::PermissionDenied);
    }
    let registry = required_registry_mode(rt);
    if !registry.is_empty() && !mode.registry.contains(registry) {
        return Err(SyscallError::PermissionDenied);
    }
    Ok(())
}

/// Enforce the mode ceiling when `granter` hands a capability of class `rt`
/// to `target`.
///
/// Exemptions, all deliberate:
/// - either side is an admin task (Silo Admin capability): admins can change
///   any mode anyway, and this keeps init's grants to boot silos working;
/// - granter and target live in the same silo: same trust domain, the mode
///   already admitted the capability for the granter;
/// - the target is in no silo: there is no mode to enforce (capability
///   permissions remain the only gate).
pub fn enforce_cap_mode_ceiling(
    granter: &Task,
    target: &Task,
    rt: ResourceType,
) -> Result<(), SyscallError> {
    if required_hardware_mode(rt).is_empty() && required_registry_mode(rt).is_empty() {
        return Ok(());
    }
    if is_admin_task(granter) || is_admin_task(target) {
        return Ok(());
    }
    let mgr = SILO_MANAGER.read();
    let Some(target_silo) = mgr.silo_for_task(target.id) else {
        return Ok(());
    };
    if mgr.silo_for_task(granter.id) == Some(target_silo) {
        return Ok(());
    }
    let silo = mgr.get(target_silo)?;
    let mode = silo.mode;
    drop(mgr);
    enforce_mode_ceiling(&mode, rt)
}

/// Enforce console access for the current task.
///
/// Only admin tasks or tasks holding a Console capability with write permission
/// can access the kernel console (SYS_WRITE fd=1/2).
pub fn enforce_console_access() -> Result<(), SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    if is_admin_task(&task) {
        return Ok(());
    }
    let mgr = SILO_MANAGER.read();
    if let Some(silo_id) = mgr.silo_for_task(task.id) {
        if let Ok(silo) = mgr.get(silo_id) {
            if matches!(silo.family, StrateFamily::SYS | StrateFamily::NET) {
                return Ok(());
            }
        }
    }
    drop(mgr);
    let required = CapPermissions {
        read: false,
        write: true,
        execute: false,
        grant: false,
        revoke: false,
    };
    if task
        .process
        .capabilities
        .lock()
        .has_resource_type_with_permissions(ResourceType::Console, required)
    {
        Ok(())
    } else {
        Err(SyscallError::PermissionDenied)
    }
}

/// Performs the sys silo event next operation.
pub fn sys_silo_event_next(_event_ptr: u64) -> Result<u64, SyscallError> {
    enforce_control_for_current_task(ControlMode::LIST)?;
    require_silo_admin()?;
    if _event_ptr == 0 {
        return Err(SyscallError::Fault);
    }

    let event = SILO_EVENTS.lock().pop_front();

    let event = match event {
        Some(e) => e,
        None => return Err(SyscallError::Again),
    };

    const EVT_SIZE: usize = core::mem::size_of::<SiloEvent>();
    let user = UserSliceWrite::new(_event_ptr, EVT_SIZE)?;
    // Serialize field by field: copying the struct wholesale would also copy
    // the uninitialized padding between `kind` and `data0` to userspace.
    let mut raw = [0u8; EVT_SIZE];
    let mut put = |offset: usize, bytes: &[u8]| {
        raw[offset..offset + bytes.len()].copy_from_slice(bytes);
    };
    put(
        core::mem::offset_of!(SiloEvent, silo_id),
        &event.silo_id.to_ne_bytes(),
    );
    put(
        core::mem::offset_of!(SiloEvent, seq),
        &event.seq.to_ne_bytes(),
    );
    put(
        core::mem::offset_of!(SiloEvent, kind),
        &(event.kind as u32).to_ne_bytes(),
    );
    put(
        core::mem::offset_of!(SiloEvent, data0),
        &event.data0.to_ne_bytes(),
    );
    put(
        core::mem::offset_of!(SiloEvent, data1),
        &event.data1.to_ne_bytes(),
    );
    put(
        core::mem::offset_of!(SiloEvent, tick),
        &event.tick.to_ne_bytes(),
    );
    user.copy_from(&raw);
    Ok(0)
}

/// Performs the sys silo suspend operation.
pub fn sys_silo_suspend(handle: u64) -> Result<u64, SyscallError> {
    enforce_control_for_current_task(ControlMode::STOP)?;
    require_silo_admin()?;
    let required = CapPermissions {
        read: false,
        write: false,
        execute: true,
        grant: false,
        revoke: false,
    };
    let silo_id = resolve_silo_handle(handle, required)?;

    // Lock is released before suspend_task (which takes the scheduler lock)
    // to avoid lock-ordering deadlock. Tasks added between the two locks
    // won't be suspended : acceptable best-effort trade-off.
    let (tasks, seq) = {
        let mut mgr = SILO_MANAGER.write();
        let silo = mgr.get_mut(silo_id)?;
        match silo.state {
            SiloState::Running => {
                silo.state = SiloState::Paused;
                let tasks = silo.tasks.clone();
                let seq = silo.stats.record(SiloEventKind::Paused);
                (tasks, seq)
            }
            _ => return Err(SyscallError::InvalidArgument),
        }
    };

    for tid in &tasks {
        crate::process::suspend_task(*tid);
    }

    push_event(SiloEvent {
        silo_id: silo_id.into(),
        seq,
        kind: SiloEventKind::Paused,
        data0: 0,
        data1: 0,
        tick: crate::process::scheduler::ticks(),
    });

    Ok(0)
}

/// Performs the sys silo resume operation.
pub fn sys_silo_resume(handle: u64) -> Result<u64, SyscallError> {
    enforce_control_for_current_task(ControlMode::STOP)?;
    require_silo_admin()?;
    let required = CapPermissions {
        read: false,
        write: false,
        execute: true,
        grant: false,
        revoke: false,
    };
    let silo_id = resolve_silo_handle(handle, required)?;

    let (tasks, seq) = {
        let mut mgr = SILO_MANAGER.write();
        let silo = mgr.get_mut(silo_id)?;
        match silo.state {
            SiloState::Paused => {
                silo.state = SiloState::Running;
                let tasks = silo.tasks.clone();
                let seq = silo.stats.record(SiloEventKind::Resumed);
                (tasks, seq)
            }
            _ => return Err(SyscallError::InvalidArgument),
        }
    };

    // Same lock-ordering pattern as sys_silo_suspend (see note there).
    for tid in &tasks {
        crate::process::resume_task(*tid);
    }

    push_event(SiloEvent {
        silo_id: silo_id.into(),
        seq,
        kind: SiloEventKind::Resumed,
        data0: 0,
        data1: 0,
        tick: crate::process::scheduler::ticks(),
    });

    Ok(0)
}

// ============================================================================
// Kernel-side CLI helpers (no capability gate : shell runs in Ring 0)
// ============================================================================

pub fn kernel_suspend_silo(selector: &str) -> Result<u32, SyscallError> {
    let (silo_id, tasks, seq) = {
        let mut mgr = SILO_MANAGER.write();
        let silo_id = resolve_selector_to_silo_id(selector, &mgr)?;
        let silo = mgr.get_mut(silo_id)?;
        match silo.state {
            SiloState::Running => {
                silo.state = SiloState::Paused;
                let t = silo.tasks.clone();
                let seq = silo.stats.record(SiloEventKind::Paused);
                (silo_id, t, seq)
            }
            _ => return Err(SyscallError::InvalidArgument),
        }
    };
    for tid in &tasks {
        crate::process::suspend_task(*tid);
    }
    push_event(SiloEvent {
        silo_id: silo_id.into(),
        seq,
        kind: SiloEventKind::Paused,
        data0: 0,
        data1: 0,
        tick: crate::process::scheduler::ticks(),
    });
    Ok(silo_id)
}

pub fn kernel_resume_silo(selector: &str) -> Result<u32, SyscallError> {
    let (silo_id, tasks, seq) = {
        let mut mgr = SILO_MANAGER.write();
        let silo_id = resolve_selector_to_silo_id(selector, &mgr)?;
        let silo = mgr.get_mut(silo_id)?;
        match silo.state {
            SiloState::Paused => {
                silo.state = SiloState::Running;
                let t = silo.tasks.clone();
                let seq = silo.stats.record(SiloEventKind::Resumed);
                (silo_id, t, seq)
            }
            _ => return Err(SyscallError::InvalidArgument),
        }
    };
    for tid in &tasks {
        crate::process::resume_task(*tid);
    }
    push_event(SiloEvent {
        silo_id: silo_id.into(),
        seq,
        kind: SiloEventKind::Resumed,
        data0: 0,
        data1: 0,
        tick: crate::process::scheduler::ticks(),
    });
    Ok(silo_id)
}

pub fn silo_detail_snapshot(selector: &str) -> Result<SiloDetailSnapshot, SyscallError> {
    // Collect only cheap, allocation-free copies under the registry lock.
    // All strings and runtime lookups are built once the lock is released.
    let (id, name, label, state, tasks, mem_used, config, family, sandboxed, stats, caps_count, unveil) = {
        let mgr = SILO_MANAGER.read();
        let silo_id = resolve_selector_to_silo_id(selector, &mgr)?;
        let s = mgr.get(silo_id)?;
        let mut unveil = HVec::<(Arc<str>, u8), 128>::new();
        for rule in &s.unveil_rules {
            let bits = (if rule.rights.read { 4 } else { 0 })
                | (if rule.rights.write { 2 } else { 0 })
                | (if rule.rights.execute { 1 } else { 0 });
            let _ = unveil.push((rule.path.clone(), bits));
        }
        (
            s.id,
            s.name.clone(),
            s.strate_label.clone(),
            s.state,
            s.tasks.clone(),
            s.memory_account.used(),
            s.config,
            s.family,
            s.sandboxed,
            s.stats,
            s.granted_caps.len(),
            unveil,
        )
    };

    let graphics_flags = config.flags
        & (SILO_FLAG_GRAPHICS
            | SILO_FLAG_WEBRTC_NATIVE
            | SILO_FLAG_GRAPHICS_READ_ONLY
            | SILO_FLAG_WEBRTC_TURN_FORCE);

    let base = SiloSnapshot {
        id: id.sid,
        tier: id.tier,
        name: String::from(name.as_ref()),
        strate_label: label.as_deref().map(String::from),
        state,
        task_count: tasks.len(),
        runtime_strates: runtime_strate_names(&tasks, label.as_deref()),
        mem_usage_bytes: mem_used,
        mem_min_bytes: config.mem_min,
        mem_max_bytes: config.mem_max,
        mode: config.mode,
        graphics_flags,
        graphics_max_sessions: config.graphics_max_sessions,
        graphics_session_ttl_sec: config.graphics_session_ttl_sec,
    };

    let cpu_stats = crate::process::scheduler::silo_cpu::stats(id.sid).unwrap_or_default();

    Ok(SiloDetailSnapshot {
        base,
        family,
        sandboxed,
        stats,
        cpu_shares: config.cpu_shares,
        cpu_quota_us: config.cpu_quota_us,
        cpu_period_us: config.cpu_period_us,
        cpu_usage_ticks: cpu_stats.usage_ticks,
        cpu_period_used_ticks: cpu_stats.period_used_ticks,
        cpu_throttled: cpu_stats.throttled,
        cpu_throttle_events: cpu_stats.throttle_events,
        cpu_affinity_mask: config.cpu_affinity_mask,
        max_tasks: config.max_tasks,
        task_ids: tasks.iter().map(|t| t.as_u64()).collect(),
        unveil_rules: unveil
            .into_iter()
            .map(|(path, bits)| (String::from(path.as_ref()), bits))
            .collect(),
        granted_caps_count: caps_count,
        cpu_features_required: config.cpu_features_required,
        cpu_features_allowed: config.cpu_features_allowed,
        xcr0_mask: config.xcr0_mask,
        graphics_flags,
        graphics_max_sessions: config.graphics_max_sessions,
        graphics_session_ttl_sec: config.graphics_session_ttl_sec,
    })
}

pub fn list_events_snapshot() -> Vec<SiloEventSnapshot> {
    let events = SILO_EVENTS.lock();
    events
        .iter()
        .map(|e| SiloEventSnapshot {
            silo_id: e.silo_id,
            seq: e.seq,
            kind: e.kind,
            data0: e.data0,
            data1: e.data1,
            tick: e.tick,
        })
        .collect()
}

pub fn list_events_for_silo(selector: &str) -> Result<Vec<SiloEventSnapshot>, SyscallError> {
    // Resolve the selector under the registry lock, then read the event ring
    // under its own lock: never hold both (SILO_MANAGER -> SILO_EVENTS only).
    let silo_id = {
        let mgr = SILO_MANAGER.read();
        resolve_selector_to_silo_id(selector, &mgr)?
    };
    let sid64 = silo_id as u64;
    let events = SILO_EVENTS.lock();
    Ok(events
        .iter()
        .filter(|e| e.silo_id == sid64)
        .map(|e| SiloEventSnapshot {
            silo_id: e.silo_id,
            seq: e.seq,
            kind: e.kind,
            data0: e.data0,
            data1: e.data1,
            tick: e.tick,
        })
        .collect())
}

pub fn kernel_pledge_silo(selector: &str, mode_val: u16) -> Result<(u16, u16), SyscallError> {
    let new_mode = OctalMode::from_octal(mode_val);
    let (silo_id, old_raw, seq) = {
        let mut mgr = SILO_MANAGER.write();
        let silo_id = resolve_selector_to_silo_id(selector, &mgr)?;
        let silo = mgr.get_mut(silo_id)?;
        let old_raw = silo.config.mode;
        silo.mode.pledge(new_mode)?;
        silo.config.mode = mode_val;
        let seq = silo.stats.record(SiloEventKind::Updated);
        (silo_id, old_raw, seq)
    };
    push_event(SiloEvent {
        silo_id: silo_id as u64,
        seq,
        kind: SiloEventKind::Updated,
        data0: mode_val as u64,
        data1: 0,
        tick: crate::process::scheduler::ticks(),
    });
    Ok((old_raw, mode_val))
}

pub fn kernel_unveil_silo(
    selector: &str,
    path: &str,
    rights_str: &str,
) -> Result<u32, SyscallError> {
    let rights = UnveilRights {
        read: rights_str.contains('r'),
        write: rights_str.contains('w'),
        execute: rights_str.contains('x'),
    };
    // Encode rights like `silo info` displays them: read = 4, write = 2,
    // execute = 1.
    let rights_enc =
        ((rights.read as u64) << 2) | ((rights.write as u64) << 1) | rights.execute as u64;
    let (silo_id, seq, rule_count) = {
        let mut mgr = SILO_MANAGER.write();
        let silo_id = resolve_selector_to_silo_id(selector, &mgr)?;
        let silo = mgr.get_mut(silo_id)?;
        if silo.sandboxed {
            return Err(SyscallError::PermissionDenied);
        }
        if let Some(rule) = silo.unveil_rules.iter_mut().find(|r| r.path.as_ref() == path) {
            // Unveil is monotonic: a later call may only narrow rights.
            rule.rights = rule.rights.intersect(rights);
        } else {
            if silo
                .unveil_rules
                .push(UnveilRule {
                    path: Arc::from(path),
                    rights,
                })
                .is_err()
            {
                log::warn!("[silo] unveil_rules full (capacity=128), rule dropped");
            }
        }
        let seq = silo.stats.record(SiloEventKind::Updated);
        (silo_id, seq, silo.unveil_rules.len() as u64)
    };
    push_event(SiloEvent {
        silo_id: silo_id as u64,
        seq,
        kind: SiloEventKind::Updated,
        data0: rights_enc,
        data1: rule_count,
        tick: crate::process::scheduler::ticks(),
    });
    Ok(silo_id)
}

pub fn kernel_sandbox_silo(selector: &str) -> Result<u32, SyscallError> {
    let silo_id = {
        let mut mgr = SILO_MANAGER.write();
        let silo_id = resolve_selector_to_silo_id(selector, &mgr)?;
        let silo = mgr.get_mut(silo_id)?;
        if !silo.sandboxed {
            silo.sandboxed = true;
            // Same irreversible reduction as SYS_SILO_ENTER_SANDBOX: drop the
            // registry digit and keep the raw ABI view in sync.
            silo.mode.registry = RegistryMode::empty();
            silo.config.mode = ((silo.mode.control.bits() as u16) << 6)
                | ((silo.mode.hardware.bits() as u16) << 3);
        }
        silo_id
    };
    crate::audit::log(
        crate::audit::AuditCategory::Security,
        0,
        silo_id,
        alloc::format!("silo sandboxed"),
    );
    Ok(silo_id)
}

/// Get the silo ID for a given task, if any.
pub fn task_silo_id(task_id: TaskId) -> Option<u32> {
    SILO_MANAGER.read().silo_for_task(task_id)
}

/// Append data to a silo's output ring buffer (called from `sys_debug_log`).
pub fn silo_output_write(silo_id: u32, data: &[u8]) {
    let mut mgr = SILO_MANAGER.write();
    if let Ok(silo) = mgr.get_mut(silo_id) {
        let buf = silo
            .output_buf
            .get_or_insert_with(|| Box::new(SiloOutputBuf::new()));
        buf.push(data);
    }
}

/// Drain the output buffer for a silo, returning accumulated bytes.
pub fn silo_output_drain(selector: &str) -> Result<Vec<u8>, SyscallError> {
    // Take the buffer under the lock, drain (allocation + copy) outside, then
    // put it back only if no concurrent writer already installed a fresh one.
    let (silo_id, mut buf) = {
        let mut mgr = SILO_MANAGER.write();
        let silo_id = resolve_selector_to_silo_id(selector, &mgr)?;
        let silo = mgr.get_mut(silo_id)?;
        match silo.output_buf.take() {
            Some(buf) => (silo_id, buf),
            None => return Ok(Vec::new()),
        }
    };
    let out = buf.drain();
    {
        let mut mgr = SILO_MANAGER.write();
        if let Ok(silo) = mgr.get_mut(silo_id) {
            if silo.output_buf.is_none() {
                silo.output_buf = Some(buf);
            }
        }
    }
    Ok(out)
}

/// Dynamically adjust resource quotas for a silo.
///
/// `key` can be: `mem_max`, `mem_min`, `max_tasks`, `cpu_shares`.
/// Values are parsed as u64 (bytes for memory, count otherwise).
pub fn kernel_limit_silo(selector: &str, key: &str, value: u64) -> Result<u32, SyscallError> {
    let mut mgr = SILO_MANAGER.write();
    let silo_id = resolve_selector_to_silo_id(selector, &mgr)?;
    let silo = mgr.get_mut(silo_id)?;
    let mut next_mem_min = silo.config.mem_min;
    let mut next_mem_max = silo.config.mem_max;
    let mut next_max_tasks = silo.config.max_tasks;
    let mut next_cpu_shares = silo.config.cpu_shares;
    match key {
        "mem_max" => next_mem_max = value,
        "mem_min" => next_mem_min = value,
        "max_tasks" => {
            if value > u32::MAX as u64 {
                return Err(SyscallError::InvalidArgument);
            }
            next_max_tasks = value as u32;
        }
        "cpu_shares" => {
            if value > u32::MAX as u64 {
                return Err(SyscallError::InvalidArgument);
            }
            let shares = value as u32;
            if shares != 0
                && !(crate::process::scheduler::silo_cpu::MIN_SHARES
                    ..=crate::process::scheduler::silo_cpu::MAX_SHARES)
                    .contains(&shares)
            {
                return Err(SyscallError::InvalidArgument);
            }
            next_cpu_shares = shares;
        }
        _ => return Err(SyscallError::InvalidArgument),
    }
    if next_mem_max != 0 && next_mem_min > next_mem_max {
        return Err(SyscallError::InvalidArgument);
    }
    silo.memory_account.set_max(next_mem_max)?;
    silo.config.mem_min = next_mem_min;
    silo.config.mem_max = next_mem_max;
    silo.config.max_tasks = next_max_tasks;
    silo.config.cpu_shares = next_cpu_shares;
    crate::audit::log(
        crate::audit::AuditCategory::Security,
        0,
        silo_id,
        alloc::format!("silo limit: {}={}", key, value),
    );
    Ok(silo_id)
}

// ============================================================================
// Fault handling (called from exception handlers)
// ============================================================================

/// Performs the dump user fault operation.
fn dump_user_fault(task_id: TaskId, reason: SiloFaultReason, extra: u64, subcode: u64, rip: u64) {
    let task_meta = crate::process::get_task_by_id(task_id).map(|task| {
        let state = task.get_state();
        let as_ref = task.process.address_space_arc();
        (
            task.pid,
            task.tid,
            task.name.clone(),
            state,
            as_ref.cr3().as_u64(),
            as_ref.is_kernel(),
        )
    });

    if let Some((pid, tid, name, state, as_cr3, as_is_kernel)) = task_meta {
        crate::serial_force_println!(
            "\x1b[31m[handle_user_fault]\x1b[0m task={} \x1b[36mpid={}\x1b[0m tid={} name='{}' state={:?} reason={:?} \x1b[35mrip={:#x}\x1b[0m \x1b[35mextra={:#x}\x1b[0m subcode={:#x} as_cr3={:#x} as_kernel={}",
            task_id.as_u64(),
            pid,
            tid,
            name,
            state,
            reason,
            rip,
            extra,
            subcode,
            as_cr3,
            as_is_kernel
        );
    } else {
        crate::serial_force_println!(
            "\x1b[31m[handle_user_fault]\x1b[0m task={} reason={:?} \x1b[35mrip={:#x}\x1b[0m \x1b[35mextra={:#x}\x1b[0m subcode={:#x} (task metadata unavailable)",
            task_id.as_u64(),
            reason,
            rip,
            extra,
            subcode
        );
    }

    if reason == SiloFaultReason::PageFault {
        let present = (subcode & 0x1) != 0;
        let write = (subcode & 0x2) != 0;
        let user = (subcode & 0x4) != 0;
        let reserved = (subcode & 0x8) != 0;
        let instr_fetch = (subcode & 0x10) != 0;
        let pkey = (subcode & 0x20) != 0;
        let shadow_stack = (subcode & 0x40) != 0;
        let sgx = (subcode & 0x8000) != 0;
        crate::serial_force_println!(
            "\x1b[31m[handle_user_fault]\x1b[0m \x1b[31mpagefault\x1b[0m \x1b[35maddr={:#x}\x1b[0m \x1b[35mrip={:#x}\x1b[0m ec={:#x} present={} write={} user={} reserved={} ifetch={} pkey={} shadow_stack={} sgx={}",
            extra,
            rip,
            subcode,
            present,
            write,
            user,
            reserved,
            instr_fetch,
            pkey,
            shadow_stack,
            sgx
        );
        if user && extra < 0x1000 {
            crate::serial_force_println!(
                "\x1b[31m[handle_user_fault]\x1b[0m \x1b[33mhint: low user address fault ({:#x}) -> probable NULL/near-NULL dereference\x1b[0m",
                extra
            );
        }
    } else {
        crate::serial_force_println!(
            "\x1b[31m[handle_user_fault]\x1b[0m \x1b[31mfault detail\x1b[0m \x1b[35mrip={:#x}\x1b[0m code={:#x}",
            rip,
            subcode
        );
    }
}

/// Handles user fault.
pub fn handle_user_fault(
    task_id: TaskId,
    reason: SiloFaultReason,
    extra: u64,
    subcode: u64,
    rip: u64,
) {
    // FORCE OUTPUT for user fault - bypasses normal logging mutexes
    crate::serial_force_println!(
        "\x1b[31;1m[handle_user_fault] CRITICAL FAULT\x1b[0m: tid={} reason={:?} rip={:#x} addr={:#x} err={:#x}",
        task_id.as_u64(),
        reason,
        rip,
        extra,
        subcode
    );

    dump_user_fault(task_id, reason, extra, subcode, rip);

    // Best-effort: map task to silo, mark crashed, emit event, kill tasks.
    let tasks = {
        let mut mgr = SILO_MANAGER.write();
        let silo_id = match mgr.silo_for_task(task_id) {
            Some(id) => id,
            None => {
                crate::serial_force_println!(
                    "[handle_user_fault] Non-silo task {} crashed (reason={:?})! Killing it.",
                    task_id.as_u64(),
                    reason
                );
                drop(mgr);
                crate::process::kill_task(task_id);
                return;
            }
        };
        let mut tasks = HVec::<TaskId, 64>::new();
        let mut fault_seq = 0u64;
        {
            if let Ok(silo) = mgr.get_mut(silo_id) {
                silo.state = SiloState::Crashed;
                tasks = silo.tasks.clone();
                fault_seq = silo.stats.record(SiloEventKind::Crashed);
            }
        }
        // Release the registry lock before touching the event ring (and
        // before the kill loop below, which re-enters task_silo_id).
        drop(mgr);
        push_event(SiloEvent {
            silo_id: silo_id.into(),
            seq: fault_seq,
            kind: SiloEventKind::Crashed,
            data0: pack_fault(reason, subcode),
            data1: extra,
            tick: crate::process::scheduler::ticks(),
        });
        tasks
    };

    for tid in &tasks {
        crate::process::kill_task(*tid);
    }
    if !tasks.contains(&task_id) {
        crate::process::kill_task(task_id);
    }
}
