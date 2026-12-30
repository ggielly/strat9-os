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

//! Silo manager (kernel-side, minimal mechanisms only)
//!
//! This module provides the core kernel structures and syscalls
//! to create and manage silos. Policy lives in userspace (silo admin).

mod memory_account;
pub(crate) use memory_account::{IpcResource, SiloMemoryAccount};
pub mod checkpoint;
pub mod grant;
use grant::GrantEntry;

use crate::{
    capability::{get_capability_manager, CapId, CapPermissions, Capability, ResourceType},
    hardware::storage::{ahci, virtio_block},
    ipc::port::{self, PortId},
    memory::{UserSliceRead, UserSliceWrite},
    process::{current_task_clone, task::Task, TaskId},
    sync::{FixedQueue, SpinLock},
    syscall::error::SyscallError,
};
use alloc::{
    boxed::Box,
    collections::{BTreeMap, BTreeSet},
    string::{String, ToString},
    sync::Arc,
    vec::Vec,
};
use core::sync::atomic::Ordering;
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

pub mod cgroup;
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

    /// True when no digit grants anything.
    pub const fn is_empty(&self) -> bool {
        self.control.bits() == 0 && self.hardware.bits() == 0 && self.registry.bits() == 0
    }

    /// Returns whether subset of.
    pub const fn is_subset_of(&self, other: &OctalMode) -> bool {
        (self.control.bits() & !other.control.bits() == 0)
            && (self.hardware.bits() & !other.hardware.bits() == 0)
            && (self.registry.bits() & !other.registry.bits() == 0)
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

/// Encode a typed octal mode back into the raw ABI `u16` layout.
const fn mode_bits(mode: &OctalMode) -> u16 {
    ((mode.control.bits() as u16) << 6)
        | ((mode.hardware.bits() as u16) << 3)
        | (mode.registry.bits() as u16)
}

/// Performs the sys silo pledge operation.
pub fn sys_silo_pledge(mode_val: u64) -> Result<u64, SyscallError> {
    let new_mode = OctalMode::from_octal(mode_val as u16);
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;

    let mut mgr = SILO_MANAGER.lock();
    if let Some(silo_id) = mgr.silo_for_task(task.id) {
        if let Ok(silo) = mgr.get_mut(silo_id) {
            silo.mode.pledge(new_mode)?;
            // Keep the raw ABI view in sync with the typed mode so out-of-range
            // input bits are dropped (same encoding as sys_silo_enter_sandbox).
            let derived = mode_bits(&silo.mode);
            silo.config.mode = derived;

            mgr.push_event(SiloEvent {
                silo_id: silo_id as u64,
                kind: SiloEventKind::Updated,
                _pad: 0,
                data0: derived as u64,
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
    let raw = user.read_to_vec()?;
    let path = core::str::from_utf8(&raw).map_err(|_| SyscallError::InvalidArgument)?;
    if path.is_empty() || !path.starts_with('/') || path.as_bytes().iter().any(|b| *b == 0) {
        return Err(SyscallError::InvalidArgument);
    }
    let path = normalize_unveil_path(path)?;
    let rights = UnveilRights::from_bits(rights_bits)?;

    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    let mut mgr = SILO_MANAGER.lock();
    let silo_id = mgr.silo_for_task(task.id).ok_or(SyscallError::BadHandle)?;
    let silo = mgr.get_mut(silo_id)?;

    if silo.unveil_locked {
        log::warn!(
            "[silo] unveil denied: sid={} is sandboxed/pledged, path='{}'",
            silo_id,
            path
        );
        return Err(SyscallError::PermissionDenied);
    }
    // No widening: a new rule may only grant rights already available on this
    // exact path via the most specific existing rule (longest-prefix match).
    // While no rule exists the silo is "open" (unchanged initial semantics).
    if !silo.unveil_rules.is_empty() {
        let effective = match most_specific_unveil_rule(&silo.unveil_rules, &path) {
            Some(rule) => rule.rights,
            None => {
                log::warn!(
                    "[silo] unveil denied: sid={} path='{}' not covered by existing rules",
                    silo_id,
                    path
                );
                return Err(SyscallError::PermissionDenied);
            }
        };
        if !rights.is_subset_of(&effective) {
            log::warn!(
                "[silo] unveil escalation denied: sid={} path='{}' requested={:?} effective={:?}",
                silo_id,
                path,
                rights,
                effective
            );
            return Err(SyscallError::PermissionDenied);
        }
    }
    if let Some(rule) = silo.unveil_rules.iter_mut().find(|r| r.path == path) {
        rule.rights = rule.rights.intersect(rights);
        return Ok(0);
    }
    if silo.unveil_rules.len() >= MAX_UNVEIL_RULES {
        return Err(SyscallError::QueueFull);
    }
    // Pre-validated: len() < MAX_UNVEIL_RULES, push cannot fail.
    let _ = silo.unveil_rules.push(UnveilRule { path, rights });
    Ok(0)
}

/// Performs the sys silo enter sandbox operation.
pub fn sys_silo_enter_sandbox() -> Result<u64, SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    let mut mgr = SILO_MANAGER.lock();
    let silo_id = mgr.silo_for_task(task.id).ok_or(SyscallError::BadHandle)?;
    let silo = mgr.get_mut(silo_id)?;
    if silo.sandboxed {
        return Ok(0);
    }
    silo.sandboxed = true;
    // OpenBSD semantics: no further unveil once sandboxed/pledged.
    silo.unveil_locked = true;
    silo.mode.registry = RegistryMode::empty();
    silo.config.mode = mode_bits(&silo.mode);
    Ok(0)
}

/// Sets the `strate_label` of a silo identified by handle.
///
/// Requires silo-admin capability. The label must be non-empty, at most 31
/// bytes, and contain ONLY ASCII alphanumeric characters, `-`, `_`, or `.`.
pub fn sys_silo_rename(handle: u64, label_ptr: u64, label_len: u64) -> Result<u64, SyscallError> {
    require_silo_admin()?;
    const MAX_LABEL: usize = 31;
    let len = label_len as usize;
    if len == 0 || len > MAX_LABEL {
        return Err(SyscallError::InvalidArgument);
    }
    let user_slice = UserSliceRead::new(label_ptr, len)?;
    let raw = user_slice.read_to_vec()?;
    let label = core::str::from_utf8(&raw).map_err(|_| SyscallError::InvalidArgument)?;
    if !is_valid_label(label) {
        return Err(SyscallError::InvalidArgument);
    }
    let silo_id = resolve_silo_handle(handle, CapPermissions::read_write())?;
    let mut mgr = SILO_MANAGER.lock();
    // Reject if another silo already owns this label.
    if mgr
        .silos
        .values()
        .any(|s| s.id.sid != silo_id && s.strate_label.as_deref() == Some(label))
    {
        return Err(SyscallError::AlreadyExists);
    }
    let silo = mgr.get_mut(silo_id)?;
    silo.strate_label = Some(Arc::from(label));
    Ok(0)
}

/// Performs the enforce silo may grant operation.
pub fn enforce_silo_may_grant() -> Result<(), SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    if is_admin_task(&task) {
        return Ok(());
    }
    let mgr = SILO_MANAGER.lock();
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
fn normalize_unveil_path(path: &str) -> Result<String, SyscallError> {
    if !path.starts_with('/') {
        return Err(SyscallError::InvalidArgument);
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
    Ok(out)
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

/// Select the most specific (longest `path`) rule that matches `path`.
fn most_specific_unveil_rule<'a>(rules: &'a [UnveilRule], path: &str) -> Option<&'a UnveilRule> {
    rules
        .iter()
        .filter(|rule| path_rule_matches(&rule.path, path))
        .max_by_key(|rule| rule.path.len())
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
    let mgr = SILO_MANAGER.lock();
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
    // Only the most specific matching rule applies: a broad `/etc` grant must
    // not widen a narrower `/etc/secret` denial.
    let Some(rule) = most_specific_unveil_rule(&silo.unveil_rules, &path) else {
        return Err(SyscallError::PermissionDenied);
    };
    let requested = UnveilRights {
        read: want_read,
        write: want_write,
        execute: want_execute,
    };
    if requested.is_subset_of(&rule.rights) {
        Ok(())
    } else {
        Err(SyscallError::PermissionDenied)
    }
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

    /// True when every right in `self` is also present in `other`.
    fn is_subset_of(&self, other: &Self) -> bool {
        (!self.read || other.read)
            && (!self.write || other.write)
            && (!self.execute || other.execute)
    }
}

#[cfg(test)]
mod unveil_tests {
    use super::*;

    fn rights(read: bool, write: bool, execute: bool) -> UnveilRights {
        UnveilRights {
            read,
            write,
            execute,
        }
    }

    fn rule(path: &str, r: UnveilRights) -> UnveilRule {
        UnveilRule {
            path: String::from(path),
            rights: r,
        }
    }

    #[test]
    fn longest_prefix_rule_wins() {
        let rules = [
            rule("/etc", rights(true, true, false)),
            rule("/etc/secret", rights(false, false, false)),
            rule("/", rights(true, true, true)),
        ];
        let selected = most_specific_unveil_rule(&rules, "/etc/secret/key").unwrap();
        assert_eq!(selected.path, "/etc/secret");
        let selected = most_specific_unveil_rule(&rules, "/etc/passwd").unwrap();
        assert_eq!(selected.path, "/etc");
        let selected = most_specific_unveil_rule(&rules, "/var/log").unwrap();
        assert_eq!(selected.path, "/");
        assert!(most_specific_unveil_rule(&rules, "/nope").is_some());
    }

    #[test]
    fn prefix_matching_respects_segment_boundary() {
        let rules = [rule("/etc", rights(true, false, false))];
        assert!(most_specific_unveil_rule(&rules, "/etc/passwd").is_some());
        assert!(most_specific_unveil_rule(&rules, "/etcetera").is_none());
    }

    #[test]
    fn subset_check_rejects_new_rights() {
        let granted = rights(true, false, false);
        assert!(rights(true, false, false).is_subset_of(&granted));
        assert!(!rights(true, true, false).is_subset_of(&granted));
    }
}

#[derive(Debug, Clone)]
struct UnveilRule {
    path: String,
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
/// Tasks in this silo run with the Linux x86_64 syscall ABI.
pub const SILO_FLAG_LINUX_ABI: u64 = strat9_abi::data::SILO_FLAG_LINUX_ABI;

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
            dma_max_domains: 0,
            dma_max_bytes: 0,
            dma_iova_base: 0,
            dma_iova_limit: 0,
            dma_fault_policy: 0,
            dma_reserved: [0; 7],
        }
    }
}

impl SiloConfig {
    /// Performs the validate operation.
    fn validate(&self) -> Result<(), SyscallError> {
        if self.mem_min > self.mem_max && self.mem_max != 0 {
            return Err(SyscallError::InvalidArgument);
        }
        // `mem_min` is policy-only: it is recorded and exposed for the silo
        // admin but not enforced by the kernel allocator.
        if self.max_tasks > 64 {
            // Task membership storage is a fixed 64-slot `HVec`.
            return Err(SyscallError::InvalidArgument);
        }
        if self.cpu_affinity_mask != 0 {
            // Reject bits that name CPU indices which are not online, and
            // masks that would select no online CPU at all.
            let mut online = [0usize; crate::arch::percpu::MAX_CPUS];
            let n = crate::arch::percpu::online_cpu_indices(&mut online);
            let allowed = online[..n].iter().fold(0u64, |mask, &cpu| {
                if cpu < u64::BITS as usize {
                    mask | (1u64 << cpu)
                } else {
                    mask
                }
            });
            if self.cpu_affinity_mask & !allowed != 0 || self.cpu_affinity_mask & allowed == 0 {
                return Err(SyscallError::InvalidArgument);
            }
        }
        if self.cpu_shares != 0
            && !(crate::process::scheduler::silo_cpu::MIN_SHARES
                ..=crate::process::scheduler::silo_cpu::MAX_SHARES)
                .contains(&self.cpu_shares)
        {
            return Err(SyscallError::InvalidArgument);
        }
        if self.cpu_quota_us > 0 && self.cpu_period_us == 0 {
            return Err(SyscallError::InvalidArgument);
        }
        if self.cpu_period_us != 0
            && !(crate::process::scheduler::silo_cpu::MIN_PERIOD_US
                ..=crate::process::scheduler::silo_cpu::MAX_PERIOD_US)
                .contains(&self.cpu_period_us)
        {
            return Err(SyscallError::InvalidArgument);
        }
        if self.cpu_quota_us != 0
            && self.cpu_quota_us < crate::process::scheduler::silo_cpu::MIN_QUOTA_US
        {
            return Err(SyscallError::InvalidArgument);
        }
        // I/O bandwidth limits have no enforcement backend yet.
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
        // DMA quotas: both ends must be page-aligned and ordered.
        if self.dma_iova_base != 0 || self.dma_iova_limit != 0 {
            if self.dma_iova_base & 0xfff != 0
                || self.dma_iova_limit & 0xfff != 0
                || self.dma_iova_base >= self.dma_iova_limit
            {
                return Err(SyscallError::InvalidArgument);
            }
        }
        if self.dma_fault_policy > 3 {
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
    /// Explicit padding (bytes 20..24) so the struct is fully initialised;
    /// keeps `code_size` at offset 24.
    _pad: u32,
    pub code_size: u64,
    pub data_size: u64,
    pub bss_size: u64,
    pub entry_point: u64,
    pub total_size: u64,
}

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SiloEventKind {
    Started = 1,
    Stopped = 2,
    Killed = 3,
    Crashed = 4,
    Paused = 5,
    Resumed = 6,
    /// Configuration/mode changed (e.g. `sys_silo_pledge`).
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
    pub kind: SiloEventKind,
    /// Explicit padding (bytes 12..16) so the struct is fully initialised;
    /// keeps `data0` at offset 16.
    _pad: u32,
    pub data0: u64,
    pub data1: u64,
    pub tick: u64,
}

#[cfg(test)]
mod abi_layout_tests {
    use super::*;

    #[test]
    fn silo_event_layout_is_stable() {
        assert_eq!(core::mem::size_of::<SiloEvent>(), 40);
        assert_eq!(core::mem::offset_of!(SiloEvent, silo_id), 0);
        assert_eq!(core::mem::offset_of!(SiloEvent, kind), 8);
        assert_eq!(core::mem::offset_of!(SiloEvent, data0), 16);
        assert_eq!(core::mem::offset_of!(SiloEvent, data1), 24);
        assert_eq!(core::mem::offset_of!(SiloEvent, tick), 32);
    }

    #[test]
    fn module_info_layout_is_stable() {
        assert_eq!(core::mem::size_of::<ModuleInfo>(), 64);
        assert_eq!(core::mem::offset_of!(ModuleInfo, code_size), 24);
        assert_eq!(core::mem::offset_of!(ModuleInfo, data_size), 32);
        assert_eq!(core::mem::offset_of!(ModuleInfo, total_size), 56);
    }

    #[test]
    fn spawn_invariants_block_user_hardware_and_control() {
        let user = SiloId::new(1000);
        assert!(kernel_check_spawn_invariants(&user, &OctalMode::from_octal(0o010)).is_err());
        assert!(kernel_check_spawn_invariants(&user, &OctalMode::from_octal(0o100)).is_err());
        assert!(kernel_check_spawn_invariants(&user, &OctalMode::from_octal(0o004)).is_ok());
        let critical = SiloId::new(1);
        assert!(kernel_check_spawn_invariants(&critical, &OctalMode::from_octal(0o777)).is_ok());
    }

    #[test]
    fn unsigned_cmod_is_rejected_and_header_overlap_blocked() {
        let mut data = [0u8; 256];
        data[..4].copy_from_slice(b"CMOD");
        let hdr = unsafe { &mut *(data.as_mut_ptr() as *mut Strat9ModuleHeader) };
        hdr.version = 1;
        hdr.cpu_arch = 0;
        hdr.flags = 0;
        assert!(parse_module_header(&data).is_err());
        // Signed flag alone must still fail closed without a trusted key.
        hdr.flags = MODULE_FLAG_SIGNED;
        assert!(parse_module_header(&data).is_err());
        // Code offset inside the unsigned header is rejected structurally.
        hdr.code_offset = 0;
        hdr.code_size = 4096;
        assert!(parse_module_header(&data).is_err());
    }
}

// data0 encoding for Crashed:
// - bits 0..15: fault reason (SiloFaultReason)
// - bits 16..31: fault subcode (arch-specific)
// - bits 32..63: reserved
pub const FAULT_SUBCODE_SHIFT: u64 = 16;

/// Performs the pack fault operation.
pub fn pack_fault(reason: SiloFaultReason, subcode: u64) -> u64 {
    (reason as u64) | (subcode << FAULT_SUBCODE_SHIFT)
}

// ============================================================================
// Internal kernel structs
// ============================================================================

/// One bind mount configured for a silo (`SYS_SILO_SET_LAUNCH`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SiloMount {
    /// Container-visible mount point (normalised absolute path).
    pub destination: String,
    /// Host path backing the mount point (normalised absolute path).
    pub source: String,
    /// Writes under this mount are refused.
    pub read_only: bool,
}

/// Path namespace of a silo: optional rootfs prefix and bind mounts.
#[derive(Clone, Debug, Default)]
pub struct SiloNamespace {
    pub rootfs: Option<String>,
    pub root_readonly: bool,
    pub mounts: Vec<SiloMount>,
}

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
    /// argv configured by `SYS_SILO_SET_LAUNCH`; empty = use the task name.
    launch_argv: Vec<String>,
    /// `KEY=VALUE` environment configured by `SYS_SILO_SET_LAUNCH`.
    launch_env: Vec<String>,
    /// Working directory configured by `SYS_SILO_SET_LAUNCH`.
    launch_cwd: Option<String>,
    /// Container rootfs configured by `SYS_SILO_SET_LAUNCH`; when set the
    /// silo's tasks resolve absolute paths under this host directory.
    rootfs: Option<String>,
    /// Bind mounts applied inside the silo rootfs namespace.
    mounts: Vec<SiloMount>,
    /// Hidden host VFS mounts that back per-silo tmpfs mounts.
    tmpfs_mounts: Vec<String>,
    /// True when writes under the rootfs prefix are refused.
    root_readonly: bool,
    /// Per-silo PID namespace (local PIDs start at 1).
    pid_namespace: bool,
    /// Namespace flags configured by `SiloLaunch::namespace_flags`
    /// (PID/UTS/mount/IPC/network/user/cgroup/time).
    namespace_flags: u64,
    /// Seccomp policy configured by `SiloLaunch` (0 allow, 1 EPERM, 2 kill).
    seccomp_default: u32,
    seccomp_active: bool,
    seccomp_rules: Vec<(u32, u32)>,
    ns_pids: Vec<(u32, TaskId)>,
    /// Per-silo UTS nodename/domainname (partial UTS namespace).
    hostname: Option<String>,
    domainname: Option<String>,
    /// Credentials applied to tasks started in this silo.
    launch_uid: u32,
    launch_gid: u32,
    /// Time namespace offsets (nanoseconds) for CLOCK_MONOTONIC/CLOCK_BOOTTIME.
    time_monotonic_offset_ns: i64,
    time_boottime_offset_ns: i64,
    /// User namespace id maps (container id -> host id).
    uid_map: Vec<strat9_abi::data::SiloIdMap>,
    gid_map: Vec<strat9_abi::data::SiloIdMap>,
    /// Per-silo cgroup hierarchy and configured path.
    cgroup_tree: cgroup::CgroupTree,
    cgroup_path: Option<String>,
    tasks: HVec<TaskId, 64>,
    granted_caps: HVec<u64, 64>,
    granted_resources: HVec<GrantedResource, 32>,
    grants: HVec<GrantEntry, 32>,
    unveil_rules: HVec<UnveilRule, 128>,
    sandboxed: bool,
    /// OpenBSD `pledge`/`unveil` semantics: once set, no new rules.
    unveil_locked: bool,
    event_seq: u64,
    /// Ring buffer capturing debug output for `silo attach`.
    output_buf: Option<Box<SiloOutputBuf>>,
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
        const CAP: usize = SILO_OUTPUT_CAPACITY;
        // Only the last CAP bytes can survive an oversized append.
        let data = if data.len() > CAP {
            &data[data.len() - CAP..]
        } else {
            data
        };
        // Make room by dropping the oldest bytes.
        let overflow = (self.count + data.len()).saturating_sub(CAP);
        if overflow > 0 {
            self.head = (self.head + overflow) % CAP;
            self.count -= overflow;
        }
        let tail = (self.head + self.count) % CAP;
        let first = data.len().min(CAP - tail);
        self.buf[tail..tail + first].copy_from_slice(&data[..first]);
        if first < data.len() {
            self.buf[..data.len() - first].copy_from_slice(&data[first..]);
        }
        self.count += data.len();
    }

    fn drain(&mut self) -> Vec<u8> {
        const CAP: usize = SILO_OUTPUT_CAPACITY;
        // `silo_output_drain` allocates here while the caller holds the silo
        // lock; capacity is reserved before the (non-allocating) copies.
        let mut out = Vec::with_capacity(self.count);
        let first = self.count.min(CAP - self.head);
        out.extend_from_slice(&self.buf[self.head..self.head + first]);
        if first < self.count {
            out.extend_from_slice(&self.buf[..self.count - first]);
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
    pub cpu_shares: u32,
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
    pub kind: SiloEventKind,
    pub data0: u64,
    pub data1: u64,
    pub tick: u64,
}

struct SiloManager {
    silos: BTreeMap<u32, Box<Silo>>,
    events: FixedQueue<SiloEvent, SILO_EVENTS_CAPACITY>,
    task_to_silo: BTreeMap<TaskId, u32>,
    /// SIDs of destroyed silos. SIDs are never reused so a stale raw-sid
    /// capability cannot alias a future silo (capability confusion / ABA).
    retired_sids: BTreeSet<u32>,
}

const SILO_EVENTS_CAPACITY: usize = 256;

impl Silo {
    /// Drop every grant applied to this silo.
    fn clear_grants(&mut self) {
        self.grants.clear();
    }

    /// Allocate the lowest free local PID for `task` when the silo has a
    /// PID namespace; returns `None` otherwise.
    fn assign_ns_pid(&mut self, task: TaskId) -> Option<u32> {
        if !self.pid_namespace {
            return None;
        }
        let mut candidate = 1u32;
        while self.ns_pids.iter().any(|(pid, _)| *pid == candidate) {
            candidate = candidate.saturating_add(1);
            if candidate == 0 {
                return None;
            }
        }
        self.ns_pids.push((candidate, task));
        Some(candidate)
    }
}

impl SiloManager {
    /// Creates a new instance.
    const fn new() -> Self {
        SiloManager {
            silos: BTreeMap::new(),
            events: FixedQueue::new(),
            task_to_silo: BTreeMap::new(),
            retired_sids: BTreeSet::new(),
        }
    }

    /// Creates silo.
    fn create_silo(&mut self, config: &SiloConfig) -> Result<SiloId, SyscallError> {
        // SID 0 is reserved: `ResourceType::Silo` uses resource 0 for the
        // singleton admin capability, so `SiloId::new(0)` must never identify
        // a usable silo (capability confusion otherwise).
        if config.sid == 0 {
            return Err(SyscallError::InvalidArgument);
        }
        // SIDs are never reused: a destroyed silo's SID stays retired so a
        // stale `(ResourceType::Silo, sid)` capability cannot control a newly
        // created silo (ABA / capability confusion).
        if self.retired_sids.contains(&config.sid) {
            return Err(SyscallError::AlreadyExists);
        }
        let id = SiloId::new(config.sid);
        if self.silos.contains_key(&id.sid) {
            return Err(SyscallError::AlreadyExists);
        }

        kernel_check_spawn_invariants(&id, &OctalMode::from_octal(config.mode))?;

        let mut name = String::from("silo-");
        name.push_str(&id.sid.to_string());

        let family = decode_family(config.family)?;
        if config.flags & SILO_FLAG_ADMIN != 0
            && (family != StrateFamily::SYS || id.tier == SiloTier::User)
        {
            return Err(SyscallError::PermissionDenied);
        }

        let silo = Silo {
            id,
            name: Arc::from(name),
            strate_label: None,
            state: SiloState::Created,
            config: *config,
            mode: OctalMode::from_octal(config.mode),
            family,
            memory_account: Arc::new(SiloMemoryAccount::new(config.mem_max)),
            flags: config.flags as u32,
            module_id: None,
            launch_argv: Vec::new(),
            launch_env: Vec::new(),
            launch_cwd: None,
            rootfs: None,
            mounts: Vec::new(),
            tmpfs_mounts: Vec::new(),
            root_readonly: false,
            pid_namespace: false,
            namespace_flags: 0,
            seccomp_default: 0,
            seccomp_active: false,
            seccomp_rules: Vec::new(),
            ns_pids: Vec::new(),
            hostname: None,
            domainname: None,
            launch_uid: 0,
            launch_gid: 0,
            time_monotonic_offset_ns: 0,
            time_boottime_offset_ns: 0,
            uid_map: Vec::new(),
            gid_map: Vec::new(),
            cgroup_tree: cgroup::CgroupTree::new(),
            cgroup_path: None,
            tasks: HVec::new(),
            granted_caps: HVec::new(),
            granted_resources: HVec::new(),
            grants: HVec::new(),
            unveil_rules: HVec::new(),
            sandboxed: false,
            unveil_locked: false,
            event_seq: 0,
            output_buf: None,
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

    /// Performs the push event operation.
    fn push_event(&mut self, ev: SiloEvent) {
        if self.events.is_full() {
            let _ = self.events.pop_front();
        }
        self.events
            .push_back(ev)
            .expect("silo event queue push must succeed after dropping oldest entry");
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

static SILO_MANAGER: SpinLock<SiloManager> = SpinLock::new(SiloManager::new());
static BOOT_REG_IN_PROGRESS: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

const SILO_ADMIN_RESOURCE: usize = 0;
const MAX_SILO_CAPS: usize = 64;
const MAX_MODULE_BLOB_LEN: usize = 64 * 1024 * 1024; // 64 MiB for large preloaded user modules such as strate-wasm
const IPC_STREAM_DATA: u32 = 0xFFFF_FFFE;
const IPC_STREAM_EOF: u32 = 0xFFFF_FFFF;
const MODULE_FLAG_SIGNED: u32 = 1 << 0;
const MODULE_FLAG_KERNEL: u32 = 1 << 1;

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
    let bytes = user.read_to_vec()?;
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

    let header_size = core::mem::size_of::<Strat9ModuleHeader>() as u64;
    // Code/data must live in the signed payload (after the header), so the
    // unsigned header bytes can never be mapped as executable code or data.
    if (header.code_size != 0 && header.code_offset < header_size)
        || (header.data_size != 0 && header.data_offset < header_size)
    {
        return Err(SyscallError::InvalidArgument);
    }
    for table_offset in [
        header.export_table_offset,
        header.import_table_offset,
        header.relocation_table_offset,
    ] {
        if table_offset != 0 && table_offset < header_size {
            return Err(SyscallError::InvalidArgument);
        }
    }

    // Flags/signature checks (Ed25519 cryptographic verification).
    //
    // Security: the signed payload is code+data ONLY (after the header).
    // The header (containing key_id and signature) is NOT signed. This
    // prevents an attacker from embedding a known key_id to trick the
    // kernel into looking up a legitimate key while verifying a bad sig.
    // Unsigned CMOD blobs are rejected outright so clearing the flag in the
    // unsigned header cannot bypass verification.
    if header.flags & MODULE_FLAG_SIGNED == 0 {
        log::warn!("[cmod] unsigned CMOD rejected");
        return Err(SyscallError::PermissionDenied);
    }
    {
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
    let ordinal_off = usize::try_from(ordinal)
        .ok()
        .and_then(|n| n.checked_mul(8))
        .ok_or(SyscallError::InvalidArgument)?;
    let entry_off = entries_off
        .checked_add(ordinal_off)
        .ok_or(SyscallError::InvalidArgument)?;
    let rva = read_u64_le(module.data.as_slice(), entry_off)?;
    Ok(rva)
}

/// Performs the require silo admin operation.
pub fn require_silo_admin() -> Result<(), SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    // SAFETY: the table is internally synchronized.
    let caps = unsafe { &*task.process.capabilities.get() };
    let required = CapPermissions {
        read: false,
        write: false,
        execute: false,
        grant: true,
        revoke: false,
    };

    if caps.has_resource_with_permissions(ResourceType::Silo, SILO_ADMIN_RESOURCE, required) {
        Ok(())
    } else {
        Err(SyscallError::PermissionDenied)
    }
}

/// Return the CPU affinity partition configured for the silo owning `task`,
/// or `0` when the task is not in a silo or the silo has no restriction.
///
/// Used by `SYS_SCHED_SETAFFINITY` to prevent a task from widening its
/// affinity beyond the silo's partition.
pub fn allowed_cpu_affinity_for_task(task: crate::process::TaskId) -> u64 {
    let mgr = SILO_MANAGER.lock();
    let Some(silo_id) = mgr.silo_for_task(task) else {
        return 0;
    };
    match mgr.get(silo_id) {
        Ok(silo) => silo.config.cpu_affinity_mask,
        Err(_) => 0,
    }
}

/// Resolve a capability handle to its resource id, checking resource type
/// and required permissions.
fn resolve_resource_handle(
    handle: u64,
    resource_type: ResourceType,
    required: CapPermissions,
) -> Result<usize, SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    let caps = unsafe { &*task.process.capabilities.get() };
    let cap_id = CapId::from_raw(handle);
    let cap = caps.get(cap_id).ok_or(SyscallError::BadHandle)?;

    // Ensure this is a capability of the expected resource type.
    if cap.resource_type != resource_type {
        return Err(SyscallError::BadHandle);
    }

    if required.is_subset_of(&cap.permissions) {
        Ok(cap.resource)
    } else {
        Err(SyscallError::PermissionDenied)
    }
}

/// Performs the resolve silo handle operation.
fn resolve_silo_handle(handle: u64, required: CapPermissions) -> Result<u32, SyscallError> {
    Ok(resolve_resource_handle(handle, ResourceType::Silo, required)? as u32)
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

#[derive(Debug)]
struct ModuleImage {
    id: u64,
    data: ModuleData,
    header: Option<Strat9ModuleHeader>,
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

    /// Performs the register operation.
    fn register(&mut self, data: Vec<u8>) -> Result<u64, SyscallError> {
        let header = parse_module_header(&data)?;
        let id = self.allocate_id()?;
        self.modules.insert(
            id,
            ModuleImage {
                id,
                data: ModuleData::Owned(Arc::from(data.into_boxed_slice())),
                header,
            },
        );
        Ok(id)
    }

    fn register_static(&mut self, data: &'static [u8]) -> Result<u64, SyscallError> {
        let header = parse_module_header(data)?;
        let id = self.allocate_id()?;
        self.modules.insert(
            id,
            ModuleImage {
                id,
                data: ModuleData::Static(data),
                header,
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
}

static MODULE_REGISTRY: SpinLock<ModuleRegistry> = SpinLock::new(ModuleRegistry::new());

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
    Some(String::from(label))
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
    if !is_valid_label(&label) {
        return Ok(());
    }
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    let mut mgr = SILO_MANAGER.lock();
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
    let mgr = SILO_MANAGER.lock();
    let silo_id = mgr.silo_for_task(task.id)?;
    let silo = mgr.get(silo_id).ok()?;
    silo.strate_label.as_deref().map(String::from)
}

/// Whether the calling task belongs to a sandboxed silo (§8).
///
/// Admin tasks and tasks with no silo are not sandboxed; this mirrors the
/// sandbox rejection paths in [`enforce_registry_bind_for_current_task`].
pub fn current_task_sandboxed() -> bool {
    let Some(task) = current_task_clone() else {
        return false;
    };
    if is_admin_task(&task) {
        return false;
    }
    let mgr = SILO_MANAGER.lock();
    let Some(silo_id) = mgr.silo_for_task(task.id) else {
        return false;
    };
    mgr.get(silo_id).map(|silo| silo.sandboxed).unwrap_or(false)
}

/// Family of the silo owning the calling task.
///
/// Used by resource-acquisition syscalls (network, PCI, …) to apply a
/// least-privilege policy without hard-coding task ids.
pub fn current_task_family() -> Option<StrateFamily> {
    let task = current_task_clone()?;
    let mgr = SILO_MANAGER.lock();
    let silo_id = mgr.silo_for_task(task.id)?;
    mgr.get(silo_id).ok().map(|silo| silo.family)
}

/// DMA quota attached to a silo.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DmaQuota {
    /// 0 = unlimited.
    pub max_domains: u32,
    /// 0 = unlimited.
    pub max_bytes: u64,
    /// 0 = backend default (`IOVA_BASE`).
    pub iova_base: u64,
    /// 0 = no upper bound.
    pub iova_limit: u64,
    pub fault_policy: crate::hardware::iommu::FaultPolicy,
}

/// SID of the silo owning the current task.
pub fn current_task_sid() -> Option<u32> {
    let task = current_task_clone()?;
    SILO_MANAGER.lock().silo_for_task(task.id)
}

/// DMA quota of the current task's silo, if it belongs to one.
pub fn current_task_dma_quota() -> Option<DmaQuota> {
    let task = current_task_clone()?;
    let mgr = SILO_MANAGER.lock();
    let sid = mgr.silo_for_task(task.id)?;
    let silo = mgr.get(sid).ok()?;
    Some(DmaQuota {
        max_domains: silo.config.dma_max_domains,
        max_bytes: grant::dma_limit(silo.grants.as_slice(), silo.config.dma_max_bytes),
        iova_base: silo.config.dma_iova_base,
        iova_limit: silo.config.dma_iova_limit,
        fault_policy: crate::hardware::iommu::FaultPolicy::from_raw(silo.config.dma_fault_policy),
    })
}

/// Performs the list silos snapshot operation.
pub fn list_silos_snapshot() -> Vec<SiloSnapshot> {
    // Preallocate outside the registry lock. Capturing Arc references and fixed
    // task arrays cannot allocate; strings and runtime lookups happen afterwards.
    let rows = loop {
        let capacity = SILO_MANAGER.lock().silos.len();
        let mut rows = Vec::with_capacity(capacity);
        let mgr = SILO_MANAGER.lock();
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

/// Best-effort, non-blocking silo lookup for allocator-internal accounting.
///
/// Reads the task's lock-free `silo_id` cache, so it never takes
/// `SILO_MANAGER` (callers may run with IRQs disabled or hold that lock).
/// The `SILO_MANAGER` task map remains the authoritative membership record;
/// `0` means the task is not in any silo.
pub fn try_silo_id_for_task(task: &Task) -> Option<u32> {
    match task.silo_id.load(Ordering::Relaxed) {
        0 => None,
        sid => Some(sid),
    }
}

/// Local PID of `task` when its silo has a PID namespace.
pub fn local_pid_for_task(task_id: TaskId) -> Option<u32> {
    let mgr = SILO_MANAGER.lock();
    let silo_id = mgr.silo_for_task(task_id)?;
    let silo = mgr.get(silo_id).ok()?;
    if !silo.pid_namespace {
        return None;
    }
    silo.ns_pids
        .iter()
        .find(|(_, tid)| *tid == task_id)
        .map(|(pid, _)| *pid)
}

/// Local PID of the current task when its silo has a PID namespace.
pub fn local_pid_for_current_task() -> Option<u32> {
    let task = current_task_clone()?;
    local_pid_for_task(task.id)
}

/// Local PID of the current thread group leader (what `getpid(2)` returns
/// inside a PID namespace, even from a non-leader thread).
pub fn local_pid_for_current_tgid() -> Option<u32> {
    let task = current_task_clone()?;
    let leader_id = crate::process::get_task_id_by_pid(task.tgid).unwrap_or(task.id);
    local_pid_for_task(leader_id)
}

/// Global TID for a local PID in the current task's PID namespace.
pub fn global_tid_for_local_pid(local_pid: crate::process::Pid) -> Option<crate::process::Tid> {
    let Some(task) = current_task_clone() else {
        return Some(local_pid);
    };
    let mgr = SILO_MANAGER.lock();
    let Some(silo_id) = mgr.silo_for_task(task.id) else {
        return Some(local_pid);
    };
    let Ok(silo) = mgr.get(silo_id) else {
        return Some(local_pid);
    };
    if !silo.pid_namespace {
        return Some(local_pid);
    }
    let task_id = silo
        .ns_pids
        .iter()
        .find(|(pid, _)| *pid == local_pid)
        .map(|(_, tid)| *tid)?;
    crate::process::get_task_by_id(task_id).map(|task| task.tid)
}

/// Local PID for a global PID in the current task's PID namespace.
pub fn local_pid_for_global_pid(global_pid: crate::process::Pid) -> Option<u32> {
    let task_id = crate::process::get_task_id_by_pid(global_pid)?;
    local_pid_for_task(task_id)
}

/// Translate a local PID in the current task's silo back to its global PID.
pub fn global_pid_for_local_pid(local_pid: crate::process::Pid) -> Option<crate::process::Pid> {
    let Some(task) = current_task_clone() else {
        return Some(local_pid);
    };
    let mgr = SILO_MANAGER.lock();
    let Some(silo_id) = mgr.silo_for_task(task.id) else {
        return Some(local_pid);
    };
    let Ok(silo) = mgr.get(silo_id) else {
        return Some(local_pid);
    };
    if !silo.pid_namespace {
        return Some(local_pid);
    }
    let task_id = silo
        .ns_pids
        .iter()
        .find(|(pid, _)| *pid == local_pid)
        .map(|(_, tid)| *tid)?;
    crate::process::get_task_by_id(task_id).map(|task| task.pid)
}

/// Local parent PID of the current task in its PID namespace (0 when the
/// parent is outside the silo, e.g. for container PID 1).
pub fn local_ppid_for_current_task() -> Option<u32> {
    let task = current_task_clone()?;
    let leader_id = crate::process::get_task_id_by_pid(task.tgid).unwrap_or(task.id);
    let local = local_pid_for_task(leader_id)?;
    if local == 0 {
        return None;
    }
    let parent_id = crate::process::get_parent_id(leader_id)?;
    let mgr = SILO_MANAGER.lock();
    let silo_id = mgr.silo_for_task(task.id)?;
    let silo = mgr.get(silo_id).ok()?;
    Some(
        silo.ns_pids
            .iter()
            .find(|(_, tid)| *tid == parent_id)
            .map(|(pid, _)| *pid)
            .unwrap_or(0),
    )
}

/// Namespace key for the current task: the silo id when the silo has the
/// given namespace flag, or 0 for the shared host namespace.
pub fn current_namespace_key(flag: u64) -> u32 {
    let Some(task) = current_task_clone() else {
        return 0;
    };
    let mgr = SILO_MANAGER.lock();
    let Some(silo_id) = mgr.silo_for_task(task.id) else {
        return 0;
    };
    match mgr.get(silo_id) {
        Ok(silo) if silo.namespace_flags & flag != 0 => silo_id,
        _ => 0,
    }
}

/// Per-silo IPC namespace key (`NS_FLAG_IPC`).
pub fn current_ipc_namespace_key() -> u32 {
    current_namespace_key(strat9_abi::data::SiloLaunch::NS_FLAG_IPC)
}

/// Per-silo network namespace key (`NS_FLAG_NET`).
pub fn current_net_namespace_key() -> u32 {
    current_namespace_key(strat9_abi::data::SiloLaunch::NS_FLAG_NET)
}

/// Per-silo user namespace key (`NS_FLAG_USER`).
pub fn current_user_namespace_key() -> u32 {
    current_namespace_key(strat9_abi::data::SiloLaunch::NS_FLAG_USER)
}

/// Per-silo cgroup namespace key (`NS_FLAG_CGROUP`).
pub fn current_cgroup_namespace_key() -> u32 {
    current_namespace_key(strat9_abi::data::SiloLaunch::NS_FLAG_CGROUP)
}

/// Snapshot of the calling task's cgroup namespace view for `/sys/fs/cgroup`.
#[derive(Clone)]
pub struct CgroupViewSnapshot {
    pub silo_id: u32,
    pub key: u32,
    pub root_path: String,
    pub task_node_path: String,
    pub tree: cgroup::CgroupTree,
    pub task_pids: Vec<u32>,
    pub memory_current: u64,
    pub namespace_root: bool,
}

/// Build the cgroup namespace view for the current task.
///
/// Tasks in a silo with `NS_FLAG_CGROUP` see their cgroup leaf as `/`; tasks
/// in a silo without the flag see the whole per-silo tree rooted at `/`.
/// Host tasks get a synthetic default root view.
pub fn cgroup_view_for_current_task() -> CgroupViewSnapshot {
    let current = current_task_clone();
    let current_tid = current.as_ref().map(|task| task.id);
    let current_pid = current.as_ref().map(|task| task.pid).unwrap_or(0);
    let snapshot = {
        let mgr = SILO_MANAGER.lock();
        current_tid.and_then(|tid| {
            let silo_id = mgr.silo_for_task(tid)?;
            let silo = mgr.get(silo_id).ok()?;
            let task_node_path = silo
                .cgroup_path
                .clone()
                .unwrap_or_else(|| String::from("/"));
            let flagged = silo.namespace_flags & strat9_abi::data::SiloLaunch::NS_FLAG_CGROUP != 0;
            let task_ids: Vec<TaskId> = silo.tasks.iter().copied().collect();
            Some((
                silo_id,
                flagged,
                silo.cgroup_tree.clone(),
                task_node_path,
                silo.memory_account.used(),
                task_ids,
            ))
        })
    };
    if let Some((silo_id, flagged, tree, task_node_path, memory_current, task_ids)) = snapshot {
        let mut task_pids = Vec::new();
        for tid in task_ids {
            if let Some(task) = crate::process::get_task_by_id(tid) {
                task_pids.push(task.pid);
            }
        }
        if task_pids.is_empty() && current_pid != 0 {
            task_pids.push(current_pid);
        }
        let root_path = if flagged {
            task_node_path.clone()
        } else {
            String::from("/")
        };
        return CgroupViewSnapshot {
            silo_id,
            key: if flagged { silo_id } else { 0 },
            root_path,
            task_node_path,
            tree,
            task_pids,
            memory_current,
            namespace_root: flagged,
        };
    }
    CgroupViewSnapshot {
        silo_id: 0,
        key: 0,
        root_path: String::from("/"),
        task_node_path: String::from("/"),
        tree: cgroup::CgroupTree::new(),
        task_pids: if current_pid != 0 {
            alloc::vec![current_pid]
        } else {
            Vec::new()
        },
        memory_current: 0,
        namespace_root: false,
    }
}

/// Silo id of the calling task, if it belongs to a silo.
pub fn current_silo_id() -> Option<u32> {
    let task = current_task_clone()?;
    let mgr = SILO_MANAGER.lock();
    mgr.silo_for_task(task.id)
}

/// Apply a cgroupfs control write to a silo's own cgroup node.
///
/// Only the silo's configured `cgroupsPath` leaf is writable. Requested
/// values are clamped against the effective limits of ancestor nodes so a
/// task can never widen a limit beyond its parent bounds; `set_limits` and
/// the silo memory account are kept in sync with the resulting effective
/// limits.
pub fn cgroupfs_apply_control(
    silo_id: u32,
    node_path: &str,
    control: &str,
    value: &str,
) -> Result<(), SyscallError> {
    let node_path = cgroup::CgroupTree::normalize_path(node_path)?;
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(SyscallError::InvalidArgument);
    }
    let mut mgr = SILO_MANAGER.lock();
    let silo = mgr.get_mut(silo_id)?;
    let expected_path = silo
        .cgroup_path
        .clone()
        .unwrap_or_else(|| String::from("/"));
    if node_path != expected_path {
        return Err(SyscallError::PermissionDenied);
    }
    let mut candidate = silo.cgroup_tree.node_limits(&node_path)?;
    match control {
        "memory.max" => {
            let new_max = if trimmed == "max" {
                0
            } else {
                trimmed
                    .parse::<u64>()
                    .map_err(|_| SyscallError::InvalidArgument)?
            };
            candidate.mem_max = new_max;
        }
        "pids.max" => {
            let new_max = if trimmed == "max" {
                0
            } else {
                let parsed = trimmed
                    .parse::<u64>()
                    .map_err(|_| SyscallError::InvalidArgument)?;
                u32::try_from(parsed).map_err(|_| SyscallError::InvalidArgument)?
            };
            candidate.max_tasks = new_max;
        }
        "cpu.shares" => {
            let shares = trimmed
                .parse::<u32>()
                .map_err(|_| SyscallError::InvalidArgument)?;
            if shares == 0
                || !(crate::process::scheduler::silo_cpu::MIN_SHARES
                    ..=crate::process::scheduler::silo_cpu::MAX_SHARES)
                    .contains(&shares)
            {
                return Err(SyscallError::InvalidArgument);
            }
            candidate.cpu_shares = shares;
        }
        "cpu.max" => {
            let mut tokens = trimmed.split_whitespace();
            let first = tokens.next().ok_or(SyscallError::InvalidArgument)?;
            let second = tokens.next();
            if tokens.next().is_some() {
                return Err(SyscallError::InvalidArgument);
            }
            let quota = if first == "max" {
                0
            } else {
                let parsed = first
                    .parse::<u64>()
                    .map_err(|_| SyscallError::InvalidArgument)?;
                if parsed == 0 {
                    return Err(SyscallError::InvalidArgument);
                }
                parsed
            };
            let period = match second {
                Some(text) => text
                    .parse::<u64>()
                    .map_err(|_| SyscallError::InvalidArgument)?,
                None => {
                    if quota != 0 {
                        return Err(SyscallError::InvalidArgument);
                    }
                    if candidate.cpu_period_us == 0 {
                        100_000
                    } else {
                        candidate.cpu_period_us
                    }
                }
            };
            candidate.cpu_quota_us = quota;
            candidate.cpu_period_us = period;
        }
        _ => return Err(SyscallError::InvalidArgument),
    }
    candidate.validate()?;
    let parent = silo.cgroup_tree.effective_parent_limits(&node_path)?;
    match control {
        "memory.max" => {
            if parent.mem_max != 0
                && (candidate.mem_max == 0 || candidate.mem_max > parent.mem_max)
            {
                candidate.mem_max = parent.mem_max;
            }
        }
        "pids.max" => {
            if parent.max_tasks != 0
                && (candidate.max_tasks == 0 || candidate.max_tasks > parent.max_tasks)
            {
                candidate.max_tasks = parent.max_tasks;
            }
        }
        "cpu.shares" => {
            if parent.cpu_shares != 0 && candidate.cpu_shares > parent.cpu_shares {
                candidate.cpu_shares = parent.cpu_shares;
            }
        }
        "cpu.max" => {
            if parent.cpu_quota_us != 0 && parent.cpu_period_us != 0 {
                let too_wide = candidate.cpu_quota_us == 0
                    || (candidate.cpu_quota_us as u128) * (parent.cpu_period_us as u128)
                        > (parent.cpu_quota_us as u128) * (candidate.cpu_period_us as u128);
                if too_wide {
                    candidate.cpu_quota_us = parent.cpu_quota_us;
                    candidate.cpu_period_us = parent.cpu_period_us;
                }
            }
        }
        _ => {}
    }
    candidate.validate()?;
    if candidate.mem_max != 0 && silo.config.mem_min > candidate.mem_max {
        return Err(SyscallError::InvalidArgument);
    }
    let controllers = silo.cgroup_tree.controllers(&node_path)?;
    if candidate.controllers_used() & !controllers != 0 {
        return Err(SyscallError::InvalidArgument);
    }
    let previous = silo.cgroup_tree.node_limits(&node_path)?;
    silo.cgroup_tree.set_limits(&node_path, candidate)?;
    if let Err(err) = silo.memory_account.set_max(candidate.mem_max) {
        let _ = silo.cgroup_tree.set_limits(&node_path, previous);
        return Err(err);
    }
    let effective = silo.cgroup_tree.effective_limits(&node_path)?;
    if effective.mem_max != 0 && silo.config.mem_min > effective.mem_max {
        let _ = silo.cgroup_tree.set_limits(&node_path, previous);
        let _ = silo.memory_account.set_max(silo.config.mem_max);
        return Err(SyscallError::InvalidArgument);
    }
    silo.config.mem_max = effective.mem_max;
    silo.config.max_tasks = effective.max_tasks;
    silo.config.cpu_shares = effective.cpu_shares;
    silo.config.cpu_quota_us = effective.cpu_quota_us;
    silo.config.cpu_period_us = effective.cpu_period_us;
    crate::audit::log(
        crate::audit::AuditCategory::Security,
        0,
        silo_id,
        alloc::format!("cgroupfs {}={}", control, trimmed),
    );
    Ok(())
}

/// `/proc/<pid>/cgroup` path relative to the task's cgroup namespace root.
pub fn cgroup_path_for_task(task_id: TaskId) -> String {
    let mgr = SILO_MANAGER.lock();
    let Some(silo_id) = mgr.silo_for_task(task_id) else {
        return String::from("/");
    };
    let Ok(silo) = mgr.get(silo_id) else {
        return String::from("/");
    };
    if silo.namespace_flags & strat9_abi::data::SiloLaunch::NS_FLAG_CGROUP != 0 {
        return String::from("/");
    }
    silo.cgroup_path
        .clone()
        .unwrap_or_else(|| String::from("/"))
}

/// Stable LSM-style security context label for `SCM_SECURITY`/`SO_PASSSEC`.
pub fn security_context_for_current_task() -> String {
    let Some(task) = current_task_clone() else {
        return String::from("strat9:host");
    };
    let silo = {
        let mgr = SILO_MANAGER.lock();
        mgr.silo_for_task(task.id)
    };
    match silo {
        Some(silo_id) => alloc::format!("strat9:silo:{}", silo_id),
        None => String::from("strat9:host"),
    }
}

/// Time-namespace offsets `(CLOCK_MONOTONIC, CLOCK_BOOTTIME)` for the current
/// task, or `None` when the task is outside a time namespace.
pub fn time_offsets_for_current_task() -> Option<(i64, i64)> {
    let task = current_task_clone()?;
    let mgr = SILO_MANAGER.lock();
    let silo_id = mgr.silo_for_task(task.id)?;
    let silo = mgr.get(silo_id).ok()?;
    if silo.namespace_flags & strat9_abi::data::SiloLaunch::NS_FLAG_TIME == 0 {
        return None;
    }
    Some((silo.time_monotonic_offset_ns, silo.time_boottime_offset_ns))
}

/// Maps a container id through a user-namespace id map to its host id.
pub(crate) fn map_container_to_host(
    map: &[strat9_abi::data::SiloIdMap],
    container_id: u32,
) -> Option<u32> {
    for entry in map {
        let start = entry.container_id as u64;
        let end = start + entry.size as u64;
        let id = container_id as u64;
        if id >= start && id < end {
            let host = entry.host_id as u64 + (id - start);
            return u32::try_from(host).ok();
        }
    }
    None
}

/// Maps a host id through a user-namespace id map to its container id.
pub(crate) fn map_host_to_container(
    map: &[strat9_abi::data::SiloIdMap],
    host_id: u32,
) -> Option<u32> {
    for entry in map {
        let start = entry.host_id as u64;
        let end = start + entry.size as u64;
        let id = host_id as u64;
        if id >= start && id < end {
            let container = entry.container_id as u64 + (id - start);
            return u32::try_from(container).ok();
        }
    }
    None
}

/// Translate a host uid to the current task's user-namespace uid.
pub fn translate_uid_from_host(host_uid: u32) -> u32 {
    let Some(task) = current_task_clone() else {
        return host_uid;
    };
    let mgr = SILO_MANAGER.lock();
    let Some(silo_id) = mgr.silo_for_task(task.id) else {
        return host_uid;
    };
    let Ok(silo) = mgr.get(silo_id) else {
        return host_uid;
    };
    if silo.namespace_flags & strat9_abi::data::SiloLaunch::NS_FLAG_USER == 0
        || silo.uid_map.is_empty()
    {
        return host_uid;
    }
    map_host_to_container(&silo.uid_map, host_uid).unwrap_or(host_uid)
}

/// Translate a user-namespace uid to the host uid used by task credentials.
pub fn translate_uid_to_host(container_uid: u32) -> Result<u32, SyscallError> {
    let Some(task) = current_task_clone() else {
        return Ok(container_uid);
    };
    let mgr = SILO_MANAGER.lock();
    let Some(silo_id) = mgr.silo_for_task(task.id) else {
        return Ok(container_uid);
    };
    let Ok(silo) = mgr.get(silo_id) else {
        return Ok(container_uid);
    };
    if silo.namespace_flags & strat9_abi::data::SiloLaunch::NS_FLAG_USER == 0
        || silo.uid_map.is_empty()
    {
        return Ok(container_uid);
    }
    map_container_to_host(&silo.uid_map, container_uid).ok_or(SyscallError::InvalidArgument)
}

/// Translate a host gid to the current task's user-namespace gid.
pub fn translate_gid_from_host(host_gid: u32) -> u32 {
    let Some(task) = current_task_clone() else {
        return host_gid;
    };
    let mgr = SILO_MANAGER.lock();
    let Some(silo_id) = mgr.silo_for_task(task.id) else {
        return host_gid;
    };
    let Ok(silo) = mgr.get(silo_id) else {
        return host_gid;
    };
    if silo.namespace_flags & strat9_abi::data::SiloLaunch::NS_FLAG_USER == 0
        || silo.gid_map.is_empty()
    {
        return host_gid;
    }
    map_host_to_container(&silo.gid_map, host_gid).unwrap_or(host_gid)
}

/// Translate a user-namespace gid to the host gid used by task credentials.
pub fn translate_gid_to_host(container_gid: u32) -> Result<u32, SyscallError> {
    let Some(task) = current_task_clone() else {
        return Ok(container_gid);
    };
    let mgr = SILO_MANAGER.lock();
    let Some(silo_id) = mgr.silo_for_task(task.id) else {
        return Ok(container_gid);
    };
    let Ok(silo) = mgr.get(silo_id) else {
        return Ok(container_gid);
    };
    if silo.namespace_flags & strat9_abi::data::SiloLaunch::NS_FLAG_USER == 0
        || silo.gid_map.is_empty()
    {
        return Ok(container_gid);
    }
    map_container_to_host(&silo.gid_map, container_gid).ok_or(SyscallError::InvalidArgument)
}

/// True when `host_uid` is root (0) or maps to container id 0 in the current
/// task's user namespace.
pub fn host_uid_is_namespace_root(host_uid: u32) -> bool {
    if host_uid == 0 {
        return true;
    }
    let Some(task) = current_task_clone() else {
        return false;
    };
    let mgr = SILO_MANAGER.lock();
    let Some(silo_id) = mgr.silo_for_task(task.id) else {
        return false;
    };
    let Ok(silo) = mgr.get(silo_id) else {
        return false;
    };
    silo.namespace_flags & strat9_abi::data::SiloLaunch::NS_FLAG_USER != 0
        && map_host_to_container(&silo.uid_map, host_uid) == Some(0)
}

/// Namespace flags configured for the current task's silo (0 outside silos).
pub fn current_namespace_flags() -> u64 {
    let Some(task) = current_task_clone() else {
        return 0;
    };
    let mgr = SILO_MANAGER.lock();
    let Some(silo_id) = mgr.silo_for_task(task.id) else {
        return 0;
    };
    mgr.get(silo_id)
        .map(|silo| silo.namespace_flags)
        .unwrap_or(0)
}

/// Combined seccomp outcome for one syscall (silo policy + process BPF).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SeccompDecision {
    Allow,
    Trace,
    UserNotif,
    Errno(u16),
    Trap,
    Kill,
}

impl SeccompDecision {
    fn rank(self) -> u8 {
        match self {
            Self::Allow => 0,
            Self::Trace => 1,
            Self::UserNotif => 2,
            Self::Errno(_) => 3,
            Self::Trap => 4,
            Self::Kill => 5,
        }
    }

    fn combine(self, other: Self) -> Self {
        if other.rank() > self.rank() {
            other
        } else {
            self
        }
    }
}

/// Enforce the current silo's seccomp policy, legacy strict mode and any
/// loaded seccomp BPF filters for a Linux syscall.
///
/// Returns `Ok(None)` when the syscall may proceed, `Ok(Some(value))` when the
/// syscall must return `value` directly (negative errno or zero), and
/// `Err(EPERM)` after queuing a fatal signal for kill/trap/strict actions.
/// `TRACE` and `USER_NOTIF` have no tracer/listener support and fail closed
/// with `ENOSYS`.
pub fn enforce_seccomp_current(
    frame: &crate::syscall::SyscallFrame,
) -> Result<Option<u64>, SyscallError> {
    let Some(task) = current_task_clone() else {
        return Ok(None);
    };
    if task
        .process
        .seccomp_strict
        .load(core::sync::atomic::Ordering::Relaxed)
        && !strat9_abi::linux::seccomp_strict_allows_syscall(frame.rax)
    {
        let _ = crate::process::send_signal(task.id, crate::process::Signal::SIGKILL);
        return Err(SyscallError::PermissionDenied);
    }
    let mut decision = SeccompDecision::Allow;
    let mut notif_listener: Option<
        alloc::sync::Arc<crate::process::seccomp_notify::SeccompListener>,
    > = None;
    {
        let mgr = SILO_MANAGER.lock();
        if let Some(silo_id) = mgr.silo_for_task(task.id) {
            if let Ok(silo) = mgr.get(silo_id) {
                if silo.seccomp_active {
                    let nr = frame.rax as u32;
                    let action = silo
                        .seccomp_rules
                        .iter()
                        .find(|(candidate, _)| *candidate == nr)
                        .map(|(_, action)| *action)
                        .unwrap_or(silo.seccomp_default);
                    let silo_decision = match action {
                        0 => SeccompDecision::Allow,
                        1 => SeccompDecision::Errno(1),
                        _ => SeccompDecision::Kill,
                    };
                    let combined = decision.combine(silo_decision);
                    if combined != decision {
                        decision = combined;
                        notif_listener = None;
                    }
                }
            }
        }
    }
    {
        let filters = task.process.seccomp_filters.lock().clone();
        if !filters.is_empty() {
            let data = strat9_abi::linux::SeccompData {
                nr: frame.rax as i32,
                arch: strat9_abi::linux::AUDIT_ARCH_X86_64,
                instruction_pointer: frame.rcx,
                args: [
                    frame.rdi, frame.rsi, frame.rdx, frame.r10, frame.r8, frame.r9,
                ],
            };
            // Linux evaluates the filter stack newest-first; on equal actions
            // the most recently installed filter (and its listener) wins.
            for filter in filters.iter().rev() {
                let filter_decision =
                    match strat9_abi::linux::eval_seccomp_filter(&filter.program, &data) {
                        Some(strat9_abi::linux::SeccompVerdict::Allow) => SeccompDecision::Allow,
                        Some(strat9_abi::linux::SeccompVerdict::Errno(errno)) => {
                            SeccompDecision::Errno(errno)
                        }
                        Some(strat9_abi::linux::SeccompVerdict::Trap) => SeccompDecision::Trap,
                        Some(strat9_abi::linux::SeccompVerdict::Trace) => SeccompDecision::Trace,
                        Some(strat9_abi::linux::SeccompVerdict::UserNotif) => {
                            SeccompDecision::UserNotif
                        }
                        Some(strat9_abi::linux::SeccompVerdict::Kill) | None => {
                            SeccompDecision::Kill
                        }
                    };
                let combined = decision.combine(filter_decision);
                if combined != decision {
                    decision = combined;
                    notif_listener = if matches!(decision, SeccompDecision::UserNotif) {
                        filter.listener.clone()
                    } else {
                        None
                    };
                }
            }
        }
    }
    match decision {
        SeccompDecision::Allow => Ok(None),
        SeccompDecision::Trace => Ok(Some(SyscallError::NotImplemented.to_raw())),
        SeccompDecision::UserNotif => {
            let Some(listener) = notif_listener else {
                return Ok(Some(SyscallError::NotImplemented.to_raw()));
            };
            let data = strat9_abi::linux::SeccompData {
                nr: frame.rax as i32,
                arch: strat9_abi::linux::AUDIT_ARCH_X86_64,
                instruction_pointer: frame.rcx,
                args: [
                    frame.rdi, frame.rsi, frame.rdx, frame.r10, frame.r8, frame.r9,
                ],
            };
            let pid = crate::silo::local_pid_for_current_task().unwrap_or(task.pid) as u32;
            match listener.submit_and_wait(task.id, pid, data) {
                None => Ok(Some(SyscallError::NotImplemented.to_raw())),
                Some(crate::process::seccomp_notify::SeccompNotifResult::Continue) => Ok(None),
                Some(crate::process::seccomp_notify::SeccompNotifResult::Return(value)) => {
                    Ok(Some(value as u64))
                }
            }
        }
        SeccompDecision::Errno(errno) => {
            if errno == 0 {
                Ok(Some(0))
            } else {
                Ok(Some((-(errno as i64)) as u64))
            }
        }
        SeccompDecision::Trap => {
            let info = crate::process::signal::SignalInfo::seccomp_sigsys(
                frame.rax as i32,
                frame.rcx,
            );
            let _ = crate::process::signal::send_signal_with_info(
                task.id,
                crate::process::Signal::SIGSYS,
                info,
            );
            Err(SyscallError::PermissionDenied)
        }
        SeccompDecision::Kill => {
            let _ = crate::process::send_signal(task.id, crate::process::Signal::SIGSYS);
            Err(SyscallError::PermissionDenied)
        }
    }
}

/// Full path namespace (rootfs + bind mounts) of the current task's silo.
pub fn namespace_for_current_task() -> SiloNamespace {
    let Some(task) = current_task_clone() else {
        return SiloNamespace::default();
    };
    let mgr = SILO_MANAGER.lock();
    let Some(silo_id) = mgr.silo_for_task(task.id) else {
        return SiloNamespace::default();
    };
    let Ok(silo) = mgr.get(silo_id) else {
        return SiloNamespace::default();
    };
    SiloNamespace {
        rootfs: silo.rootfs.clone(),
        root_readonly: silo.root_readonly,
        mounts: silo.mounts.clone(),
    }
}

/// Container rootfs prefix configured for the current task's silo.
pub fn rootfs_for_current_task() -> Option<String> {
    let task = current_task_clone()?;
    let mgr = SILO_MANAGER.lock();
    let silo_id = mgr.silo_for_task(task.id)?;
    mgr.get(silo_id).ok()?.rootfs.clone()
}

/// UTS nodename/domainname configured for the current task's silo.
pub fn uts_for_current_task() -> Option<(String, String)> {
    let task = current_task_clone()?;
    let mgr = SILO_MANAGER.lock();
    let silo_id = mgr.silo_for_task(task.id)?;
    let silo = mgr.get(silo_id).ok()?;
    if silo.hostname.is_none() && silo.domainname.is_none() {
        return None;
    }
    Some((
        silo.hostname.clone().unwrap_or_default(),
        silo.domainname.clone().unwrap_or_default(),
    ))
}

/// Return silo identity + memory accounting for a task, if the task belongs to a silo.
///
/// Tuple layout:
/// - silo id (u32)
/// - optional label
/// - current usage bytes
/// - configured minimum bytes
/// - configured maximum bytes (0 = unlimited)
pub fn silo_info_for_task(task_id: TaskId) -> Option<(u32, Option<String>, u64, u64, u64)> {
    let mgr = SILO_MANAGER.lock();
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
            SILO_MANAGER.lock().silos.remove(&sid);
        }
        MODULE_REGISTRY.lock().remove(self.module_id);
    }
}

/// Performs the kernel spawn strate operation.
pub fn kernel_spawn_strate(
    elf_data: &[u8],
    label: Option<&str>,
    dev_path: Option<&str>,
) -> Result<u32, SyscallError> {
    let module_id = {
        let mut registry = MODULE_REGISTRY.lock();
        registry.register(elf_data.to_vec())?
    };

    let mut pending = PendingStrateLaunch {
        module_id,
        silo_id: None,
        committed: false,
    };
    let silo_id = {
        let mut mgr = SILO_MANAGER.lock();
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
            launch_argv: Vec::new(),
            launch_env: Vec::new(),
            launch_cwd: None,
            rootfs: None,
            mounts: Vec::new(),
            tmpfs_mounts: Vec::new(),
            root_readonly: false,
            pid_namespace: false,
            namespace_flags: 0,
            seccomp_default: 0,
            seccomp_active: false,
            seccomp_rules: Vec::new(),
            ns_pids: Vec::new(),
            hostname: None,
            domainname: None,
            launch_uid: 0,
            launch_gid: 0,
            time_monotonic_offset_ns: 0,
            time_boottime_offset_ns: 0,
            uid_map: Vec::new(),
            gid_map: Vec::new(),
            cgroup_tree: cgroup::CgroupTree::new(),
            cgroup_path: None,
            tasks: HVec::new(),
            granted_caps: HVec::new(),
            granted_resources: HVec::new(),
            grants: HVec::new(),
            unveil_rules: HVec::new(),
            sandboxed: false,
            unveil_locked: false,
            event_seq: 0,
            output_buf: None,
        };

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

    let load = (|| -> Result<_, SyscallError> {
        let display = {
            let mgr = SILO_MANAGER.lock();
            let silo = mgr.get(silo_id)?;
            silo.strate_label
                .as_deref()
                .map(String::from)
                .unwrap_or_else(|| alloc::format!("silo-{}", silo.id.sid))
        };
        let task_name = alloc::format!("silo-{}/strate-admin-{}", silo_id, display);
        let account = {
            let mgr = SILO_MANAGER.lock();
            mgr.get(silo_id)?.memory_account.clone()
        };
        crate::process::elf::load_elf_task_in_silo(
            module_data.as_slice(),
            &task_name,
            &[],
            &[],
            None,
            &seed_caps,
            account,
        )
        .map_err(map_elf_start_error)
    })();
    let task = match load {
        Ok(task) => task,
        Err(err) => {
            // Seed capabilities are registered globally: revoke them so a
            // failed load does not leak silo-admin/Volume authority.
            let manager = get_capability_manager();
            for cap in &seed_caps {
                manager.revoke_capability(cap.id);
            }
            return Err(err);
        }
    };
    let task_id = task.id;

    let mut mgr = SILO_MANAGER.lock();
    {
        let silo = mgr.get_mut(silo_id)?;
        silo.tasks
            .push(task_id)
            .map_err(|_| SyscallError::QueueFull)?;
        silo.assign_ns_pid(task_id);
        silo.state = SiloState::Running;
        let fpu_xcr0 = unsafe { (*task.fpu_state.get()).xcr0_mask };
        let effective_xcr0 = (silo.config.xcr0_mask & fpu_xcr0) | 0x3;
        task.xcr0_mask
            .store(effective_xcr0, core::sync::atomic::Ordering::Relaxed);
        // Propagate silo CPU affinity to task for scheduler placement.
        let affinity = silo.config.cpu_affinity_mask;
        if affinity != 0 {
            task.affinity_mask
                .store(affinity, core::sync::atomic::Ordering::Relaxed);
        }
    }
    mgr.map_task(task_id, silo_id);
    task.silo_id.store(silo_id, Ordering::Relaxed);
    mgr.push_event(SiloEvent {
        silo_id: silo_id.into(),
        kind: SiloEventKind::Started,
        _pad: 0,
        data0: 0,
        data1: 0,
        tick: crate::process::scheduler::ticks(),
    });
    crate::process::add_task(task);
    drop(mgr);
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
        let mgr = SILO_MANAGER.lock();
        resolve_selector_to_silo_id(selector, &mgr)?
    };
    let tasks = stop_or_kill_silo_by_id(silo_id, force_kill, false)?;
    request_silo_task_termination(&tasks, force_kill);
    Ok(silo_id)
}

/// Performs the kernel start silo operation.
pub fn kernel_start_silo(selector: &str) -> Result<u32, SyscallError> {
    let silo_id = {
        let mgr = SILO_MANAGER.lock();
        resolve_selector_to_silo_id(selector, &mgr)?
    };
    let _ = start_silo_by_id(silo_id, None)?;
    Ok(silo_id)
}

/// Performs the kernel destroy silo operation.
pub fn kernel_destroy_silo(selector: &str) -> Result<u32, SyscallError> {
    let silo_id = {
        let mgr = SILO_MANAGER.lock();
        resolve_selector_to_silo_id(selector, &mgr)?
    };
    destroy_quiescent_silo(silo_id)
}

/// Removes a quiescent silo and drops the module blob it owns.
///
/// Shared by the selector-based kernel path and the handle-based syscall.
/// The silo is re-checked under the manager lock, so a concurrent state change
/// between a selector/handle lookup and this call can only make it fail with
/// `NotFound` or `InvalidArgument`, never destroy a running silo.
fn destroy_quiescent_silo(silo_id: u32) -> Result<u32, SyscallError> {
    let (module_id, tmpfs_mounts) = {
        let mut mgr = SILO_MANAGER.lock();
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
        let tmpfs_mounts = mgr
            .get(silo_id)
            .map(|silo| silo.tmpfs_mounts.clone())
            .unwrap_or_default();
        let _ = mgr.silos.remove(&silo_id);
        // SIDs are never reused: retiring the SID here (under the same lock)
        // ensures a stale raw-sid capability cannot alias a future silo.
        mgr.retired_sids.insert(silo_id);
        (module_id, tmpfs_mounts)
    };
    for prefix in tmpfs_mounts {
        let _ = crate::vfs::unmount(&prefix);
    }
    if let Some(module_id) = module_id {
        let mut registry = MODULE_REGISTRY.lock();
        let _ = registry.remove(module_id);
    }
    Ok(silo_id)
}

/// Performs the sys silo destroy operation.
///
/// Handle-based counterpart of [`kernel_destroy_silo`]: init tears down a silo
/// it created but could not bring up, so the kernel does not keep an empty
/// silo (and its module blob) for the rest of the boot.
pub fn sys_silo_destroy(handle: u64) -> Result<u64, SyscallError> {
    require_silo_admin()?;
    let silo_id = resolve_silo_handle(handle, CapPermissions::read_write())?;
    Ok(u64::from(destroy_quiescent_silo(silo_id)?))
}

/// Performs the kernel rename silo label operation.
pub fn kernel_rename_silo_label(selector: &str, new_label: &str) -> Result<u32, SyscallError> {
    if !is_valid_label(new_label) {
        return Err(SyscallError::InvalidArgument);
    }
    let mut mgr = SILO_MANAGER.lock();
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
        let mgr = SILO_MANAGER.lock();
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
            launch_argv: Vec::new(),
            launch_env: Vec::new(),
            launch_cwd: None,
            rootfs: None,
            mounts: Vec::new(),
            tmpfs_mounts: Vec::new(),
            root_readonly: false,
            pid_namespace: false,
            namespace_flags: 0,
            seccomp_default: 0,
            seccomp_active: false,
            seccomp_rules: Vec::new(),
            ns_pids: Vec::new(),
            hostname: None,
            domainname: None,
            launch_uid: 0,
            launch_gid: 0,
            time_monotonic_offset_ns: 0,
            time_boottime_offset_ns: 0,
            uid_map: Vec::new(),
            gid_map: Vec::new(),
            cgroup_tree: cgroup::CgroupTree::new(),
            cgroup_path: None,
            tasks: {
                let mut v = HVec::new();
                let _ = v.push(task_id);
                v
            },
            granted_caps: HVec::new(),
            granted_resources: HVec::new(),
            grants: HVec::new(),
            unveil_rules: HVec::new(),
            sandboxed: false,
            unveil_locked: false,
            event_seq: 0,
            output_buf: None,
        };

        let task = crate::process::get_task_by_id(task_id).ok_or(SyscallError::NotFound)?;
        let address_space = task.process.address_space_arc();

        let mut mgr = SILO_MANAGER.lock();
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
        task.silo_id.store(id.sid, Ordering::Relaxed);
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
    Ok(resolve_resource_handle(handle, ResourceType::Module, required)? as u64)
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
    // SAFETY: the table is internally synchronized.
    unsafe { (&*task.process.capabilities.get()).insert(cap) }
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
                let path_buf = user.read_to_vec()?;
                let path =
                    core::str::from_utf8(&path_buf).map_err(|_| SyscallError::InvalidArgument)?;
                let data = crate::vfs::get_initfs_file_bytes(path).ok_or_else(|| {
                    log::warn!("module_load: initfs path not found: '{}'", path);
                    SyscallError::NotFound
                })?;
                let mut registry = MODULE_REGISTRY.lock();
                let id = registry.register_static(data)?;
                drop(registry);

                let cap = get_capability_manager().create_capability(
                    ResourceType::Module,
                    id as usize,
                    CapPermissions::all(),
                );

                let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
                let cap_id = unsafe { (&*task.process.capabilities.get()).insert(cap) };
                return Ok(cap_id.as_u64());
            }
        }

        let user = UserSliceRead::new(fd_or_ptr, len)?;
        let data = user.read_to_vec()?;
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

        let mut registry = MODULE_REGISTRY.lock();
        let id = registry.register(data)?;
        drop(registry);

        let cap = get_capability_manager().create_capability(
            ResourceType::Module,
            id as usize,
            CapPermissions::all(),
        );

        let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
        let cap_id = unsafe { (&*task.process.capabilities.get()).insert(cap) };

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
    let caps = unsafe { &*task.process.capabilities.get() };
    let required = CapPermissions {
        read: true,
        write: false,
        execute: false,
        grant: false,
        revoke: false,
    };
    let cap = caps
        .get_with_permissions(CapId::from_raw(fd_or_ptr), required)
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

    let mut registry = MODULE_REGISTRY.lock();
    let id = registry.register(data)?;
    drop(registry);

    let cap = get_capability_manager().create_capability(
        ResourceType::Module,
        id as usize,
        CapPermissions::all(),
    );

    let cap_id = unsafe { (&*task.process.capabilities.get()).insert(cap) };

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
    let mut registry = MODULE_REGISTRY.lock();
    registry.remove(module_id);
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
    let rva = resolve_export_offset(module, _ordinal)?;
    let header = module.header.ok_or(SyscallError::InvalidArgument)?;
    Ok(header.code_offset.saturating_add(rva))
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

    let info = ModuleInfo {
        id: module.id,
        format,
        flags,
        version,
        cpu_arch,
        reserved: 0,
        _pad: 0,
        code_size,
        data_size,
        bss_size,
        entry_point,
        total_size: module.data.len() as u64,
    };

    const INFO_SIZE: usize = core::mem::size_of::<ModuleInfo>();
    let user = UserSliceWrite::new(out_ptr, INFO_SIZE)?;
    let src =
        unsafe { core::slice::from_raw_parts(&info as *const ModuleInfo as *const u8, INFO_SIZE) };
    user.copy_from(src);
    Ok(0)
}

// ============================================================================
// Syscall handlers (kernel entry points)
// ============================================================================

/// Performs the sys silo create operation.
pub fn sys_silo_create(config_ptr: u64) -> Result<u64, SyscallError> {
    require_silo_admin()?;
    let config = read_user_config(config_ptr)?;
    config.validate()?;
    let (granted_caps, granted_resources) = collect_granted(&config)?;

    let mut mgr = SILO_MANAGER.lock();
    let id = mgr.create_silo(&config)?;
    {
        let silo = mgr.get_mut(id.sid)?;
        silo.granted_caps = granted_caps;
        silo.granted_resources = granted_resources;
    }
    drop(mgr);

    let cap = get_capability_manager().create_capability(
        ResourceType::Silo,
        id.sid as usize,
        CapPermissions::all(),
    );

    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    let cap_id = unsafe { (&*task.process.capabilities.get()).insert(cap) };

    Ok(cap_id.as_u64())
}

/// Validates and collects the `caps_ptr`/`caps_len` grant list of `config`
/// against the caller's capabilities.
fn collect_granted(
    config: &SiloConfig,
) -> Result<(HVec<u64, 64>, HVec<GrantedResource, 32>), SyscallError> {
    let mut granted_caps = HVec::<u64, 64>::new();
    let mut granted_resources = HVec::<GrantedResource, 32>::new();
    if config.caps_len > 0 {
        let caps_list = read_caps_list(config.caps_ptr, config.caps_len)?;
        let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
        let caps = unsafe { &*task.process.capabilities.get() };

        for cap_handle in caps_list {
            let cap = caps
                .get(CapId::from_raw(cap_handle))
                .ok_or(SyscallError::BadHandle)?;
            if !cap.permissions.grant {
                return Err(SyscallError::PermissionDenied);
            }
            if !is_delegated_resource(cap.resource_type) {
                return Err(SyscallError::InvalidArgument);
            }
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
            );
        }
    }
    Ok((granted_caps, granted_resources))
}

/// Performs the sys silo config operation.
pub fn sys_silo_config(handle: u64, res_ptr: u64) -> Result<u64, SyscallError> {
    require_silo_admin()?;
    let config = read_user_config(res_ptr)?;
    config.validate()?;
    let family = decode_family(config.family)?;

    let (granted_caps, granted_resources) = collect_granted(&config)?;

    let sid = resolve_silo_handle(handle, CapPermissions::read_write())?;
    let mut mgr = SILO_MANAGER.lock();
    let silo = mgr.get_mut(sid as u32)?;

    if config.sid != 0 && config.sid != silo.id.sid {
        return Err(SyscallError::InvalidArgument);
    }
    if config.flags & SILO_FLAG_ADMIN != 0
        && (family != StrateFamily::SYS || silo.id.tier == SiloTier::User)
    {
        return Err(SyscallError::PermissionDenied);
    }
    let requested_mode = OctalMode::from_octal(config.mode);
    kernel_check_spawn_invariants(&silo.id, &requested_mode)?;
    // Identity/mode/capability changes are only allowed while the silo has no
    // live tasks. Memory caps have their own live path (`kernel_limit_silo`).
    // Reject the whole call while live: checking only a subset of fields let
    // callers mutate unchecked limits on a running silo.
    let editable = matches!(
        silo.state,
        SiloState::Created | SiloState::Ready | SiloState::Stopped | SiloState::Crashed
    );
    if !editable {
        return Err(SyscallError::InvalidArgument);
    }
    if silo.sandboxed
        && (!requested_mode.is_subset_of(&silo.mode)
            || !requested_mode.registry.is_empty()
            || config.family != silo.config.family
            || config.flags != silo.config.flags
            || granted_caps != silo.granted_caps
            || granted_resources != silo.granted_resources)
    {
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
    Ok(0)
}

/// Whether a silo family may be granted hardware access (IRQ/PCI/DMA).
fn family_allows_hardware_grants(family: StrateFamily) -> bool {
    matches!(family, StrateFamily::SYS | StrateFamily::DRV)
}

/// Whether a silo family may be granted writable PATH access.
///
/// Mirrors the family mode ceiling (`Family::ceiling()` in init-config):
/// registry `BIND` (octal `0o002`) is present for SYS/DRV/FS/NET but not for
/// WASM/USR, whose registry ceiling is `LOOKUP` only.
fn family_allows_path_write(family: StrateFamily) -> bool {
    matches!(
        family,
        StrateFamily::SYS | StrateFamily::DRV | StrateFamily::FS | StrateFamily::NET
    )
}

/// Performs the sys silo grant operation.
pub fn sys_silo_grant(silo_handle: u64, desc_ptr: u64, count: u64) -> Result<u64, SyscallError> {
    require_silo_admin()?;
    if count == 0 || count > 32 {
        return Err(SyscallError::InvalidArgument);
    }
    const DESC_SIZE: usize = core::mem::size_of::<strat9_abi::data::SiloGrantDesc>();
    let byte_len = (count as usize)
        .checked_mul(DESC_SIZE)
        .ok_or(SyscallError::InvalidArgument)?;
    let user = UserSliceRead::new(desc_ptr, byte_len)?;
    let bytes = user.read_to_vec()?;

    let mut entries = Vec::with_capacity(count as usize);
    for chunk in bytes.chunks_exact(DESC_SIZE) {
        // SAFETY: chunk is exactly DESC_SIZE bytes copied from userspace.
        let desc = unsafe {
            core::ptr::read_unaligned(chunk.as_ptr() as *const strat9_abi::data::SiloGrantDesc)
        };
        let path_bytes = if desc.kind == strat9_abi::data::SILO_GRANT_PATH {
            if desc.len == 0 || desc.len > grant::MAX_GRANT_PATH_LEN as u64 {
                return Err(SyscallError::InvalidArgument);
            }
            let path_user = UserSliceRead::new(desc.id, desc.len as usize)?;
            Some(path_user.read_to_vec()?)
        } else {
            None
        };
        entries.push(grant::parse_desc(&desc, path_bytes.as_deref())?);
    }

    let sid = resolve_silo_handle(silo_handle, CapPermissions::read_write())?;
    let mut mgr = SILO_MANAGER.lock();
    let silo = mgr.get_mut(sid)?;

    let editable = matches!(
        silo.state,
        SiloState::Created | SiloState::Ready | SiloState::Stopped | SiloState::Crashed
    );
    if !editable {
        return Err(SyscallError::InvalidArgument);
    }
    if silo.sandboxed {
        return Err(SyscallError::PermissionDenied);
    }

    for entry in &entries {
        match entry.kind() {
            grant::GrantKind::Path => {
                if entry.write() && !family_allows_path_write(silo.family) {
                    return Err(SyscallError::PermissionDenied);
                }
            }
            grant::GrantKind::Irq | grant::GrantKind::Pci | grant::GrantKind::Dma => {
                if !family_allows_hardware_grants(silo.family) {
                    return Err(SyscallError::PermissionDenied);
                }
            }
        }
    }

    // Apply all entries atomically: a capacity failure must not leave a
    // partially updated grant set.
    let mut staged = silo.grants.clone();
    for entry in entries {
        if let Some(existing) = staged.iter_mut().find(|e| e.same_subject(&entry)) {
            existing.merge_from(&entry);
        } else if staged.push(entry).is_err() {
            return Err(SyscallError::NoSpace);
        }
    }
    silo.grants = staged;
    Ok(0)
}

/// Clears the grant set of a silo so it can be replaced before restart.
///
/// Admin-only and editable-state only: a silo with live tasks (`Running` or
/// `Paused`) rejects the reset with `InvalidArgument`.
pub fn sys_silo_grant_reset(silo_handle: u64) -> Result<u64, SyscallError> {
    require_silo_admin()?;
    let sid = resolve_silo_handle(silo_handle, CapPermissions::read_write())?;
    let mut mgr = SILO_MANAGER.lock();
    let silo = mgr.get_mut(sid)?;

    let editable = matches!(
        silo.state,
        SiloState::Created | SiloState::Ready | SiloState::Stopped | SiloState::Crashed
    );
    if !editable {
        return Err(SyscallError::InvalidArgument);
    }
    if silo.sandboxed {
        return Err(SyscallError::PermissionDenied);
    }

    silo.clear_grants();
    mgr.push_event(SiloEvent {
        silo_id: sid as u64,
        kind: SiloEventKind::Updated,
        _pad: 0,
        data0: 0,
        data1: 0,
        tick: crate::process::scheduler::ticks(),
    });
    Ok(0)
}

/// Maximum bytes accepted for one `SiloLaunch` argv/env buffer.
const MAX_LAUNCH_BUFFER: u64 = 64 * 1024;
/// Maximum entries accepted in argv or env.
const MAX_LAUNCH_ENTRIES: usize = 256;
/// Maximum length of one argv/env/cwd string.
const MAX_LAUNCH_STRING: usize = 4096;

fn read_launch_strings(ptr: u64, len: u64) -> Result<Vec<String>, SyscallError> {
    if len == 0 {
        return Ok(Vec::new());
    }
    if ptr == 0 || len > MAX_LAUNCH_BUFFER {
        return Err(SyscallError::InvalidArgument);
    }
    let bytes = UserSliceRead::new(ptr, len as usize)?.read_to_vec()?;
    if bytes.last().copied() != Some(0) {
        return Err(SyscallError::InvalidArgument);
    }
    let body = &bytes[..bytes.len() - 1];
    if body.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for chunk in body.split(|&b| b == 0) {
        if chunk.is_empty() || chunk.len() > MAX_LAUNCH_STRING {
            return Err(SyscallError::InvalidArgument);
        }
        if out.len() >= MAX_LAUNCH_ENTRIES {
            return Err(SyscallError::NoSpace);
        }
        let text = core::str::from_utf8(chunk).map_err(|_| SyscallError::InvalidArgument)?;
        out.try_reserve(1).map_err(|_| SyscallError::OutOfMemory)?;
        out.push(String::from(text));
    }
    Ok(out)
}

/// Reads an optional NUL-terminated text value (cgroups path) from userspace.
fn read_launch_text(ptr: u64, len: u64) -> Result<Option<String>, SyscallError> {
    if len == 0 {
        return Ok(None);
    }
    if ptr == 0 || len > 256 {
        return Err(SyscallError::InvalidArgument);
    }
    let bytes = UserSliceRead::new(ptr, len as usize)?.read_to_vec()?;
    if bytes.len() != len as usize {
        return Err(SyscallError::Fault);
    }
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    if bytes[..end].is_empty() {
        return Ok(None);
    }
    let text = core::str::from_utf8(&bytes[..end]).map_err(|_| SyscallError::InvalidArgument)?;
    Ok(Some(String::from(text)))
}

/// Reads an optional NUL-terminated absolute path from a launch buffer.
fn read_launch_path(ptr: u64, len: u64) -> Result<Option<String>, SyscallError> {
    if len == 0 {
        return Ok(None);
    }
    if ptr == 0 || len > MAX_LAUNCH_STRING as u64 {
        return Err(SyscallError::InvalidArgument);
    }
    let bytes = UserSliceRead::new(ptr, len as usize)?.read_to_vec()?;
    let end = bytes
        .iter()
        .position(|&b| b == 0)
        .ok_or(SyscallError::InvalidArgument)?;
    let text = core::str::from_utf8(&bytes[..end]).map_err(|_| SyscallError::InvalidArgument)?;
    if !text.starts_with('/') || text.bytes().any(|b| b == 0) {
        return Err(SyscallError::InvalidArgument);
    }
    Ok(Some(String::from(text)))
}

/// Reads an optional NUL-terminated short name (UTS hostname/domainname).
fn read_launch_name(ptr: u64, len: u64) -> Result<Option<String>, SyscallError> {
    if len == 0 {
        return Ok(None);
    }
    const MAX_UTS_NAME: u64 = 65;
    if ptr == 0 || len > MAX_UTS_NAME {
        return Err(SyscallError::InvalidArgument);
    }
    let bytes = UserSliceRead::new(ptr, len as usize)?.read_to_vec()?;
    let end = bytes
        .iter()
        .position(|&b| b == 0)
        .ok_or(SyscallError::InvalidArgument)?;
    let text = core::str::from_utf8(&bytes[..end]).map_err(|_| SyscallError::InvalidArgument)?;
    if text.bytes().any(|b| b == 0) {
        return Err(SyscallError::InvalidArgument);
    }
    Ok(Some(String::from(text)))
}

/// Normalises an absolute mount path, refusing `..` components.
fn normalize_mount_path(path: &str) -> Option<String> {
    if !path.starts_with('/') {
        return None;
    }
    let mut parts: Vec<&str> = Vec::new();
    for segment in path.split('/') {
        match segment {
            "" | "." => {}
            ".." => return None,
            other => parts.push(other),
        }
    }
    let mut out = String::new();
    for part in parts {
        out.push('/');
        out.push_str(part);
    }
    if out.is_empty() {
        out.push('/');
    }
    Some(out)
}

static TMPFS_SEQ: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

fn read_launch_mounts(
    silo_id: u32,
    ptr: u64,
    count: u64,
) -> Result<(Vec<SiloMount>, Vec<String>), SyscallError> {
    const MAX_MOUNTS: u64 = 32;
    if count == 0 {
        return Ok((Vec::new(), Vec::new()));
    }
    if ptr == 0 || count > MAX_MOUNTS {
        return Err(SyscallError::InvalidArgument);
    }
    let byte_len = (count as usize)
        .checked_mul(strat9_abi::data::SiloMountDesc::SIZE)
        .ok_or(SyscallError::InvalidArgument)?;
    let raw = UserSliceRead::new(ptr, byte_len)?.read_to_vec()?;
    if raw.len() != byte_len {
        return Err(SyscallError::InvalidArgument);
    }
    let mut mounts: Vec<SiloMount> = Vec::new();
    let mut mounted_tmpfs: Vec<String> = Vec::new();
    let cleanup = |mounted: &Vec<String>| {
        for prefix in mounted {
            let _ = crate::vfs::unmount(prefix);
        }
    };
    mounts
        .try_reserve(count as usize)
        .map_err(|_| SyscallError::OutOfMemory)?;
    for index in 0..count as usize {
        let base = index * strat9_abi::data::SiloMountDesc::SIZE;
        let field = |offset: usize| -> u64 {
            let start = base + offset;
            u64::from_le_bytes([
                raw[start],
                raw[start + 1],
                raw[start + 2],
                raw[start + 3],
                raw[start + 4],
                raw[start + 5],
                raw[start + 6],
                raw[start + 7],
            ])
        };
        let flags = field(32);
        if flags
            & !(strat9_abi::data::SiloMountDesc::FLAG_READ_ONLY
                | strat9_abi::data::SiloMountDesc::FLAG_TMPFS)
            != 0
        {
            cleanup(&mounted_tmpfs);
            return Err(SyscallError::InvalidArgument);
        }
        let dest_raw = match read_launch_path(field(0), field(8)) {
            Ok(Some(path)) => path,
            Ok(None) => {
                cleanup(&mounted_tmpfs);
                return Err(SyscallError::InvalidArgument);
            }
            Err(err) => {
                cleanup(&mounted_tmpfs);
                return Err(err);
            }
        };
        let destination = match normalize_mount_path(&dest_raw) {
            Some(path) => path,
            None => {
                cleanup(&mounted_tmpfs);
                return Err(SyscallError::InvalidArgument);
            }
        };
        let read_only = flags & strat9_abi::data::SiloMountDesc::FLAG_READ_ONLY != 0;
        if flags & strat9_abi::data::SiloMountDesc::FLAG_TMPFS != 0 {
            let seq = TMPFS_SEQ.fetch_add(1, Ordering::Relaxed);
            let prefix = alloc::format!("/.silo-mounts/{}-{}", silo_id, seq);
            let scheme: crate::vfs::DynScheme =
                alloc::sync::Arc::new(crate::vfs::RamfsScheme::new());
            if let Err(err) = crate::vfs::mount(&prefix, scheme, None) {
                cleanup(&mounted_tmpfs);
                return Err(err);
            }
            mounted_tmpfs.push(prefix.clone());
            mounts.push(SiloMount {
                destination,
                source: prefix,
                read_only,
            });
            continue;
        }
        let src_raw = match read_launch_path(field(16), field(24)) {
            Ok(Some(path)) => path,
            Ok(None) => {
                cleanup(&mounted_tmpfs);
                return Err(SyscallError::InvalidArgument);
            }
            Err(err) => {
                cleanup(&mounted_tmpfs);
                return Err(err);
            }
        };
        let source = match normalize_mount_path(&src_raw) {
            Some(path) => path,
            None => {
                cleanup(&mounted_tmpfs);
                return Err(SyscallError::InvalidArgument);
            }
        };
        mounts.push(SiloMount {
            destination,
            source,
            read_only,
        });
    }
    Ok((mounts, mounted_tmpfs))
}

/// SYS_SILO_SET_LAUNCH (815): configure argv/env/cwd for the next start.
///
/// The caller must hold the silo-admin capability and a write capability on
/// the handle. The silo must be editable and not sandboxed. All buffers are
/// copied before returning, so the caller may free them immediately.
fn read_id_maps(ptr: u64, count: u64) -> Result<Vec<strat9_abi::data::SiloIdMap>, SyscallError> {
    if count > 32 {
        return Err(SyscallError::InvalidArgument);
    }
    if count == 0 {
        return Ok(Vec::new());
    }
    if ptr == 0 {
        return Err(SyscallError::Fault);
    }
    let len = usize::try_from(count)
        .ok()
        .and_then(|c| c.checked_mul(strat9_abi::data::SiloIdMap::SIZE))
        .ok_or(SyscallError::InvalidArgument)?;
    let bytes = UserSliceRead::new(ptr, len)?.read_to_vec()?;
    if bytes.len() != len {
        return Err(SyscallError::Fault);
    }
    let mut out: Vec<strat9_abi::data::SiloIdMap> = Vec::new();
    out.try_reserve(count as usize)
        .map_err(|_| SyscallError::OutOfMemory)?;
    for chunk in bytes.chunks_exact(strat9_abi::data::SiloIdMap::SIZE) {
        let container_id = u32::from_le_bytes(chunk[0..4].try_into().unwrap());
        let host_id = u32::from_le_bytes(chunk[4..8].try_into().unwrap());
        let size = u32::from_le_bytes(chunk[8..12].try_into().unwrap());
        if size == 0
            || (container_id as u64) + (size as u64) > (1u64 << 32)
            || (host_id as u64) + (size as u64) > (1u64 << 32)
        {
            return Err(SyscallError::InvalidArgument);
        }
        for prev in &out {
            let pc_end = prev.container_id as u64 + prev.size as u64;
            let ph_end = prev.host_id as u64 + prev.size as u64;
            if (container_id as u64) < pc_end
                && (prev.container_id as u64) < (container_id as u64) + (size as u64)
            {
                return Err(SyscallError::InvalidArgument);
            }
            if (host_id as u64) < ph_end && (prev.host_id as u64) < (host_id as u64) + (size as u64)
            {
                return Err(SyscallError::InvalidArgument);
            }
        }
        out.push(strat9_abi::data::SiloIdMap {
            container_id,
            host_id,
            size,
            _reserved: 0,
        });
    }
    Ok(out)
}

pub fn sys_silo_set_launch(handle: u64, launch_ptr: u64) -> Result<u64, SyscallError> {
    require_silo_admin()?;
    let sid = resolve_silo_handle(handle, CapPermissions::read_write())?;
    if launch_ptr == 0 {
        return Err(SyscallError::Fault);
    }
    let raw = UserSliceRead::new(launch_ptr, strat9_abi::data::SiloLaunch::SIZE)?.read_to_vec()?;
    if raw.len() != strat9_abi::data::SiloLaunch::SIZE {
        return Err(SyscallError::InvalidArgument);
    }
    let field = |index: usize| -> u64 {
        let start = index * 8;
        u64::from_le_bytes([
            raw[start],
            raw[start + 1],
            raw[start + 2],
            raw[start + 3],
            raw[start + 4],
            raw[start + 5],
            raw[start + 6],
            raw[start + 7],
        ])
    };

    let argv = read_launch_strings(field(0), field(1))?;
    let env = read_launch_strings(field(2), field(3))?;
    let cwd = read_launch_path(field(4), field(5))?;
    let rootfs = read_launch_path(field(6), field(7))?;
    let hostname = read_launch_name(field(8), field(9))?;
    let domainname = read_launch_name(field(10), field(11))?;
    let launch_uid = u32::try_from(field(12)).map_err(|_| SyscallError::InvalidArgument)?;
    let launch_gid = u32::try_from(field(13)).map_err(|_| SyscallError::InvalidArgument)?;
    let root_flags = field(16);
    if root_flags & !1 != 0 {
        return Err(SyscallError::InvalidArgument);
    }
    let root_readonly = root_flags & 1 != 0;
    let namespace_flags = field(17);
    if namespace_flags & !strat9_abi::data::SiloLaunch::NS_FLAG_ALL != 0 {
        return Err(SyscallError::InvalidArgument);
    }
    let pid_namespace = namespace_flags & strat9_abi::data::SiloLaunch::NS_FLAG_PID != 0;
    let seccomp_default = field(18);
    if seccomp_default > 2 {
        return Err(SyscallError::InvalidArgument);
    }
    let seccomp_rules_ptr = field(19);
    let seccomp_rules_count = field(20);
    let time_monotonic_offset_ns = field(21) as i64;
    let time_boottime_offset_ns = field(22) as i64;
    let uid_map = read_id_maps(field(23), field(24))?;
    let gid_map = read_id_maps(field(25), field(26))?;
    let cgroups_path = match read_launch_text(field(27), field(28))? {
        Some(raw) => Some(cgroup::CgroupTree::normalize_path(&raw)?),
        None => None,
    };
    if seccomp_rules_count > 512 {
        return Err(SyscallError::InvalidArgument);
    }
    let mut seccomp_rules: Vec<(u32, u32)> = Vec::new();
    if seccomp_rules_count != 0 {
        if seccomp_rules_ptr == 0 {
            return Err(SyscallError::Fault);
        }
        let rule_bytes = UserSliceRead::new(seccomp_rules_ptr, (seccomp_rules_count as usize) * 8)?
            .read_to_vec()?;
        seccomp_rules
            .try_reserve(seccomp_rules_count as usize)
            .map_err(|_| SyscallError::OutOfMemory)?;
        for chunk in rule_bytes.chunks_exact(8) {
            let nr = u32::from_le_bytes(chunk[0..4].try_into().unwrap());
            let action = u32::from_le_bytes(chunk[4..8].try_into().unwrap());
            if action > 2 {
                return Err(SyscallError::InvalidArgument);
            }
            seccomp_rules.push((nr, action));
        }
    }
    let seccomp_active = seccomp_default != 0 || !seccomp_rules.is_empty();

    // Validate the target before creating any tmpfs mounts.
    let config_limits = {
        let mgr = SILO_MANAGER.lock();
        let silo = mgr.get(sid)?;
        let editable = matches!(
            silo.state,
            SiloState::Created | SiloState::Ready | SiloState::Stopped | SiloState::Crashed
        );
        if !editable {
            return Err(SyscallError::InvalidArgument);
        }
        if silo.sandboxed {
            return Err(SyscallError::PermissionDenied);
        }
        cgroup::CgroupLimits {
            mem_max: silo.config.mem_max,
            cpu_shares: silo.config.cpu_shares,
            cpu_quota_us: silo.config.cpu_quota_us,
            cpu_period_us: silo.config.cpu_period_us,
            max_tasks: silo.config.max_tasks,
        }
    };
    let mut cgroup_tree = cgroup::CgroupTree::new();
    let mut effective_limits = config_limits;
    if let Some(path) = &cgroups_path {
        cgroup_tree.ensure_path(path)?;
        cgroup_tree.set_limits(path, config_limits)?;
        effective_limits = cgroup_tree.effective_limits(path)?;
    }
    let (mounts, tmpfs_mounts) = read_launch_mounts(sid, field(14), field(15))?;
    let old_tmpfs = {
        let mut mgr = SILO_MANAGER.lock();
        let silo = match mgr.get_mut(sid) {
            Ok(silo) => silo,
            Err(err) => {
                for prefix in &tmpfs_mounts {
                    let _ = crate::vfs::unmount(prefix);
                }
                return Err(err);
            }
        };
        let editable = matches!(
            silo.state,
            SiloState::Created | SiloState::Ready | SiloState::Stopped | SiloState::Crashed
        );
        if !editable || silo.sandboxed {
            for prefix in &tmpfs_mounts {
                let _ = crate::vfs::unmount(prefix);
            }
            return Err(if editable {
                SyscallError::PermissionDenied
            } else {
                SyscallError::InvalidArgument
            });
        }
        silo.launch_argv = argv;
        silo.launch_env = env;
        silo.launch_cwd = cwd;
        silo.rootfs = rootfs;
        silo.root_readonly = root_readonly;
        silo.hostname = hostname;
        silo.domainname = domainname;
        silo.launch_uid = launch_uid;
        silo.launch_gid = launch_gid;
        silo.time_monotonic_offset_ns = time_monotonic_offset_ns;
        silo.time_boottime_offset_ns = time_boottime_offset_ns;
        silo.uid_map = uid_map;
        silo.gid_map = gid_map;
        silo.cgroup_tree = cgroup_tree;
        silo.cgroup_path = cgroups_path;
        silo.config.mem_max = effective_limits.mem_max;
        silo.config.cpu_shares = effective_limits.cpu_shares;
        silo.config.cpu_quota_us = effective_limits.cpu_quota_us;
        silo.config.cpu_period_us = effective_limits.cpu_period_us;
        silo.config.max_tasks = effective_limits.max_tasks;
        let _ = silo.memory_account.set_max(effective_limits.mem_max);
        silo.mounts = mounts;
        silo.pid_namespace = pid_namespace;
        silo.namespace_flags = namespace_flags;
        silo.seccomp_default = seccomp_default as u32;
        silo.seccomp_active = seccomp_active;
        silo.seccomp_rules = seccomp_rules;
        silo.ns_pids.clear();
        core::mem::replace(&mut silo.tmpfs_mounts, tmpfs_mounts)
    };
    {
        let mut mgr = SILO_MANAGER.lock();
        mgr.push_event(SiloEvent {
            silo_id: sid as u64,
            kind: SiloEventKind::Updated,
            _pad: 0,
            data0: 0,
            data1: 0,
            tick: crate::process::scheduler::ticks(),
        });
    }
    for prefix in old_tmpfs {
        let _ = crate::vfs::unmount(&prefix);
    }
    Ok(0)
}

/// Performs the sys silo attach module operation.
pub fn sys_silo_attach_module(handle: u64, module_handle: u64) -> Result<u64, SyscallError> {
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

    let mut mgr = SILO_MANAGER.lock();
    let silo = mgr.get_mut(silo_id)?;
    if silo.sandboxed {
        return Err(SyscallError::PermissionDenied);
    }

    match silo.state {
        SiloState::Created | SiloState::Stopped | SiloState::Ready => {
            silo.module_id = Some(module_id);
            silo.state = SiloState::Ready;
            Ok(0)
        }
        SiloState::Running | SiloState::Paused => {
            silo.module_id = Some(module_id);
            Ok(0)
        }
        _ => Err(SyscallError::InvalidArgument),
    }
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
        launch_argv,
        launch_env,
        launch_cwd,
        launch_rootfs,
        launch_uid,
        launch_gid,
        namespace_flags,
        uid_map,
        gid_map,
    ) = {
        let mut mgr = SILO_MANAGER.lock();
        let silo = mgr.get_mut(silo_id)?;
        let previous_state = silo.state;
        let can_start = matches!(previous_state, SiloState::Ready | SiloState::Stopped);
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
        let launch_argv = silo.launch_argv.clone();
        let launch_env = silo.launch_env.clone();
        let launch_cwd = silo.launch_cwd.clone();
        let launch_rootfs = silo.rootfs.clone();
        let launch_uid = silo.launch_uid;
        let launch_gid = silo.launch_gid;
        let namespace_flags = silo.namespace_flags;
        let uid_map = silo.uid_map.clone();
        let gid_map = silo.gid_map.clone();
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
            launch_argv,
            launch_env,
            launch_cwd,
            launch_rootfs,
            launch_uid,
            launch_gid,
            namespace_flags,
            uid_map,
            gid_map,
        )
    };

    if !can_start {
        return Err(SyscallError::InvalidArgument);
    }
    if !within_task_limit {
        return Err(SyscallError::QueueFull);
    }

    let rollback_loading = |state: SiloState| {
        let mut mgr = SILO_MANAGER.lock();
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
        let caps = unsafe { &*task.process.capabilities.get() };
        let mut out = Vec::with_capacity(granted_caps.len());
        for handle in granted_caps {
            // Enforce: caller must currently hold the capability.
            if !silo_has_capability(&task, handle) {
                rollback_loading(previous_state);
                return Err(SyscallError::PermissionDenied);
            }
            let Some(mut dup) = caps.duplicate(CapId::from_raw(handle)) else {
                rollback_loading(previous_state);
                return Err(SyscallError::PermissionDenied);
            };
            // Capability-confusion guard: granted_caps stores raw handle
            // slots recorded when the silo was configured (possibly by a
            // different process). Slot numbers are per-process: the starter
            // could hold an unrelated capability at the same slot. Verify
            // the duplicated capability actually matches a resource that
            // was explicitly granted to this silo before seeding it.
            let Some(grant) = granted_resources
                .iter()
                .find(|g| g.resource_type == dup.resource_type && g.resource == dup.resource)
            else {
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
            };
            // The grant's permissions are the authority ceiling: never widen
            // the delegated capability beyond what the silo was granted.
            dup.permissions = dup.permissions.intersection(&grant.permissions);
            if dup.permissions.is_none() {
                log::warn!(
                    "[silo] start sid={}: cap handle {} narrowed to no \
                     permissions by granted resource - denied",
                    silo_id,
                    handle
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
        let mgr = SILO_MANAGER.lock();
        mgr.get(silo_id)?.memory_account.clone()
    };
    let launch_argv_refs: Vec<&str> = launch_argv.iter().map(String::as_str).collect();
    let launch_env_refs: Vec<&str> = launch_env.iter().map(String::as_str).collect();
    let load_result = crate::process::elf::load_elf_task_in_silo(
        module_data.as_slice(),
        &task_name,
        &launch_argv_refs,
        &launch_env_refs,
        launch_rootfs.as_deref(),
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
            // Only the admin capability is globally registered here; the
            // duplicated grants live solely in `seed_caps`. Revoke all ids
            // (missing ones are a no-op) so a failed load leaks no authority.
            let manager = get_capability_manager();
            for cap in &seed_caps {
                manager.revoke_capability(cap.id);
            }
            rollback_loading(previous_state);
            return Err(e);
        }
    };
    if silo_flags & SILO_FLAG_LINUX_ABI != 0 {
        task.process.set_abi(crate::process::ProcessAbi::Linux);
    }
    if let Some(cwd) = launch_cwd {
        *task.process.cwd.lock() = cwd;
    }
    let (host_launch_uid, host_launch_gid) =
        if namespace_flags & strat9_abi::data::SiloLaunch::NS_FLAG_USER != 0 {
            (
                map_container_to_host(&uid_map, launch_uid).unwrap_or(launch_uid),
                map_container_to_host(&gid_map, launch_gid).unwrap_or(launch_gid),
            )
        } else {
            (launch_uid, launch_gid)
        };
    task.uid.store(host_launch_uid, Ordering::Relaxed);
    task.euid.store(host_launch_uid, Ordering::Relaxed);
    task.gid.store(host_launch_gid, Ordering::Relaxed);
    task.egid.store(host_launch_gid, Ordering::Relaxed);
    let task_id = task.id;
    let task_pid = task.pid;

    // Give the silo an EOF stdin so that any read(0, …) returns 0 immediately
    // instead of EBADF (which can cause busy-loops) or blocking on the
    // keyboard (which would steal input from the foreground shell).
    let bg_stdin = crate::vfs::create_background_stdin();
    task.process
        .fd_table
        .lock()
        .insert_at(crate::vfs::STDIN, bg_stdin);

    let mut mgr = SILO_MANAGER.lock();
    {
        let silo = match mgr.get_mut(silo_id) {
            Ok(silo) => silo,
            Err(e) => {
                // The silo vanished concurrently. Dropping `task` releases its
                // `Arc<Process>`; the final `AddressSpace` drop unmaps user
                // regions and releases the silo memory account (see
                // `AddressSpace::Drop`). No silent leak.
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
        if silo.tasks.push(task_id).is_err() {
            // Unreachable after the capacity check above; if it ever happens,
            // dropping `task` reclaims its address space / memory account as
            // described above.
            drop(mgr);
            rollback_loading(previous_state);
            return Err(SyscallError::QueueFull);
        }
        silo.state = SiloState::Running;
        let fpu_xcr0 = unsafe { (*task.fpu_state.get()).xcr0_mask };
        let effective_xcr0 = (silo.config.xcr0_mask & fpu_xcr0) | 0x3;
        task.xcr0_mask
            .store(effective_xcr0, core::sync::atomic::Ordering::Relaxed);
        // Propagate silo CPU affinity to task for scheduler placement.
        let affinity = silo.config.cpu_affinity_mask;
        if affinity != 0 {
            task.affinity_mask
                .store(affinity, core::sync::atomic::Ordering::Relaxed);
        }
    }
    mgr.map_task(task_id, silo_id);
    task.silo_id.store(silo_id, Ordering::Relaxed);
    mgr.push_event(SiloEvent {
        silo_id: silo_id.into(),
        kind: SiloEventKind::Started,
        _pad: 0,
        data0: 0,
        data1: 0,
        tick: crate::process::scheduler::ticks(),
    });
    crate::process::add_task(task);
    drop(mgr);
    Ok(task_pid as u64)
}

/// Performs the sys silo start operation.
pub fn sys_silo_start(handle: u64) -> Result<u64, SyscallError> {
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
    require_silo_admin()?;
    if name_len > 64 {
        return Err(SyscallError::InvalidArgument);
    }
    let bytes = UserSliceRead::new(name_ptr, name_len as usize)?.read_to_vec()?;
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
/// transitions a running/paused silo to `Stopped` when its last task is gone.
pub fn on_task_terminated(task_id: TaskId) {
    let mut mgr = SILO_MANAGER.lock();
    let silo_id = match mgr.silo_for_task(task_id) {
        Some(id) => id,
        None => return,
    };
    mgr.unmap_task(task_id);

    let mut emit_stopped = false;
    if let Ok(silo) = mgr.get_mut(silo_id) {
        if let Some(pos) = silo.tasks.iter().position(|tid| *tid == task_id) {
            silo.tasks.swap_remove(pos);
        }
        silo.ns_pids.retain(|(_, tid)| *tid != task_id);
        if silo.tasks.is_empty() {
            match silo.state {
                SiloState::Running
                | SiloState::Paused
                | SiloState::Stopping
                | SiloState::Crashed => {
                    silo.state = SiloState::Stopped;
                    silo.event_seq = silo.event_seq.wrapping_add(1);
                    emit_stopped = true;
                }
                _ => {}
            }
        }
    }

    if emit_stopped {
        mgr.push_event(SiloEvent {
            silo_id: silo_id.into(),
            kind: SiloEventKind::Stopped,
            _pad: 0,
            data0: 0,
            data1: 0,
            tick: crate::process::scheduler::ticks(),
        });
        drop(mgr);
        // A dead silo must not keep DMA mappings alive.  The IOMMU layer
        // takes its own locks, so this runs after SILO_MANAGER is released.
        crate::hardware::iommu::revoke_owner(silo_id);
    }
}

/// Stops or kill silo by id.
fn stop_or_kill_silo_by_id(
    silo_id: u32,
    force_kill: bool,
    require_running: bool,
) -> Result<HVec<TaskId, 64>, SyscallError> {
    let mut mgr = SILO_MANAGER.lock();
    let tasks = {
        let silo = mgr.get_mut(silo_id)?;
        match silo.state {
            SiloState::Running | SiloState::Paused | SiloState::Stopping | SiloState::Crashed => {
                // Membership survives until the scheduler's termination callback.
                // It remains available to security checks and memory cleanup.
                silo.state = if silo.tasks.is_empty() {
                    SiloState::Stopped
                } else {
                    SiloState::Stopping
                };
                silo.tasks.clone()
            }
            SiloState::Created | SiloState::Ready | SiloState::Stopped if !require_running => {
                HVec::new()
            }
            _ => return Err(SyscallError::InvalidArgument),
        }
    };
    if force_kill {
        mgr.push_event(SiloEvent {
            silo_id: silo_id.into(),
            kind: SiloEventKind::Killed,
            _pad: 0,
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
            if task.is_kernel() {
                crate::process::kill_task(*tid);
            } else {
                // User tasks exit cleanly through signal delivery (normal
                // syscall-return path) so their fds, IPC ports, bindings and
                // deferred silo cleanup are released. A force stop sends
                // SIGKILL instead of tearing the task down under its feet.
                let signal = if force_kill {
                    crate::process::Signal::SIGKILL
                } else {
                    crate::process::Signal::SIGTERM
                };
                let _ = crate::process::send_signal(*tid, signal);
            }
        }
    }
}

/// Admit descendants before publication, preserving silo limits and affinity.
/// Keeping the registry lock through publication prevents stop racing admission.
/// Selftest helper: create a running silo with time, user and network
/// namespaces and map an already-created task into it.
#[cfg(feature = "selftest")]
pub fn test_attach_task_time_namespace(
    task: &Arc<Task>,
    monotonic_offset_ns: i64,
    boottime_offset_ns: i64,
    uid_map: &[strat9_abi::data::SiloIdMap],
    gid_map: &[strat9_abi::data::SiloIdMap],
) -> Result<u32, SyscallError> {
    let mut mgr = SILO_MANAGER.lock();
    let mut sid = 2000u32;
    while mgr.silos.contains_key(&sid) || mgr.retired_sids.contains(&sid) {
        sid = sid.checked_add(1).ok_or(SyscallError::OutOfMemory)?;
    }
    let mut cfg = SiloConfig {
        sid,
        mode: 0o000,
        family: StrateFamily::USR as u8,
        ..SiloConfig::default()
    };
    cfg.xcr0_mask = compute_silo_xcr0(&cfg);
    let id = mgr.create_silo(&cfg)?;
    let silo = mgr.get_mut(id.sid)?;
    silo.state = SiloState::Running;
    let mut namespace_flags = strat9_abi::data::SiloLaunch::NS_FLAG_TIME
        | strat9_abi::data::SiloLaunch::NS_FLAG_NET
        | strat9_abi::data::SiloLaunch::NS_FLAG_CGROUP;
    if !uid_map.is_empty() || !gid_map.is_empty() {
        namespace_flags |= strat9_abi::data::SiloLaunch::NS_FLAG_USER;
    }
    silo.namespace_flags = namespace_flags;
    silo.time_monotonic_offset_ns = monotonic_offset_ns;
    silo.time_boottime_offset_ns = boottime_offset_ns;
    silo.uid_map = uid_map.to_vec();
    silo.gid_map = gid_map.to_vec();
    let mut cgroup_tree = cgroup::CgroupTree::new();
    cgroup_tree.ensure_path("/parent/child")?;
    cgroup_tree.set_limits(
        "/parent",
        cgroup::CgroupLimits {
            mem_max: 128 * 1024 * 1024,
            cpu_shares: 512,
            cpu_quota_us: 80_000,
            cpu_period_us: 100_000,
            max_tasks: 32,
        },
    )?;
    cgroup_tree.set_limits(
        "/parent/child",
        cgroup::CgroupLimits {
            mem_max: 64 * 1024 * 1024,
            cpu_shares: 256,
            cpu_quota_us: 50_000,
            cpu_period_us: 100_000,
            max_tasks: 16,
        },
    )?;
    silo.cgroup_tree = cgroup_tree;
    silo.cgroup_path = Some(String::from("/parent/child"));
    silo.tasks
        .push(task.id)
        .map_err(|_| SyscallError::QueueFull)?;
    mgr.task_to_silo.insert(task.id, id.sid);
    task.silo_id.store(id.sid, Ordering::Relaxed);
    Ok(id.sid)
}

pub(crate) fn add_child_task_to_silo(parent: TaskId, child: Arc<Task>) -> Result<(), SyscallError> {
    let mut mgr = SILO_MANAGER.lock();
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
        silo.assign_ns_pid(child.id);
        mgr.map_task(child.id, sid);
        child.silo_id.store(sid, Ordering::Relaxed);
    }
    crate::process::scheduler::add_task_with_parent(child, parent);
    Ok(())
}

/// Performs the sys silo stop operation.
pub fn sys_silo_stop(handle: u64) -> Result<u64, SyscallError> {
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
    let caps = unsafe { &*task.process.capabilities.get() };
    caps.get(CapId::from_raw(cap_id)).is_some()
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
    let caps = unsafe { &*task.process.capabilities.get() };
    let required = CapPermissions {
        read: false,
        write: false,
        execute: false,
        grant: true,
        revoke: false,
    };
    caps.has_resource_with_permissions(ResourceType::Silo, SILO_ADMIN_RESOURCE, required)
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
    requested.is_subset_of(&allowed)
}

/// Performs the add or merge granted resource operation.
fn add_or_merge_granted_resource(list: &mut HVec<GrantedResource, 32>, grant: GrantedResource) {
    for existing in list.iter_mut() {
        if existing.resource_type == grant.resource_type && existing.resource == grant.resource {
            existing.permissions = merge_permissions(existing.permissions, grant.permissions);
            return;
        }
    }
    if list.push(grant).is_err() {
        log::warn!("[silo] granted_resources full (capacity=32), resource dropped");
    }
}

/// Performs the register current task granted resource operation.
pub fn register_current_task_granted_resource(
    resource_type: ResourceType,
    resource: usize,
    permissions: CapPermissions,
) -> Result<(), SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    let mut mgr = SILO_MANAGER.lock();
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
    );
    Ok(())
}

/// Enforce that the current task may use a delegated capability.
pub fn enforce_cap_for_current_task(handle: u64) -> Result<(), SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;

    // Admin tasks bypass delegated-cap enforcement.
    if is_admin_task(&task) {
        return Ok(());
    }

    let caps = unsafe { &*task.process.capabilities.get() };
    let cap = caps
        .get(CapId::from_raw(handle))
        .ok_or(SyscallError::BadHandle)?;

    if !is_delegated_resource(cap.resource_type) {
        return Ok(());
    }

    let mgr = SILO_MANAGER.lock();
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

/// Check the current task's silo mode against a required octal mode.
fn enforce_mode_for_current_task(required: OctalMode) -> Result<(), SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    if is_admin_task(&task) {
        return Ok(());
    }
    let mgr = SILO_MANAGER.lock();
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

/// Require Hardware-digit bits (Le_Socle access) for the current task.
pub fn enforce_hardware_for_current_task(required: HardwareMode) -> Result<(), SyscallError> {
    enforce_mode_for_current_task(OctalMode {
        control: ControlMode::empty(),
        hardware: required,
        registry: RegistryMode::empty(),
    })
}

/// Best-effort read of a silo's CPU control config:
/// `(cpu_shares, cpu_quota_us, cpu_period_us)`.
///
/// Non-blocking (`try_lock`) so it is safe to call from scheduler safe
/// points (deferred tick accounting) without inverting the
/// `SILO_MANAGER -> scheduler` lock order. Returns `None` when the registry
/// is contended or the silo does not exist.
pub fn try_silo_cpu_config(silo_id: u32) -> Option<(u32, u64, u64)> {
    let mgr = SILO_MANAGER.try_lock()?;
    let silo = mgr.get(silo_id).ok()?;
    Some((
        silo.config.cpu_shares,
        silo.config.cpu_quota_us,
        silo.config.cpu_period_us,
    ))
}

/// Performs the enforce registry bind for current task operation.
pub fn enforce_registry_bind_for_current_task() -> Result<(), SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    if is_admin_task(&task) {
        return Ok(());
    }
    let mgr = SILO_MANAGER.lock();
    let silo_id = mgr
        .silo_for_task(task.id)
        .ok_or(SyscallError::PermissionDenied)?;
    let silo = mgr.get(silo_id)?;
    if silo.sandboxed {
        return Err(SyscallError::PermissionDenied);
    }
    if silo.mode.registry.contains(RegistryMode::BIND) {
        Ok(())
    } else {
        Err(SyscallError::PermissionDenied)
    }
}

/// Performs the enforce registry lookup for current task operation.
/// Whether the calling task may hold a foreign `EP_MINT` right (§8 of the IPC
/// v2 spec): silo admin, a task outside any silo (kernel/boot), or a silo with
/// `RegistryMode::PROXY` that is not sandboxed.
pub fn current_task_may_proxy() -> bool {
    let Some(task) = current_task_clone() else {
        return true;
    };
    if is_admin_task(&task) {
        return true;
    }
    let mgr = SILO_MANAGER.lock();
    let Some(silo_id) = mgr.silo_for_task(task.id) else {
        return true;
    };
    mgr.get(silo_id)
        .map(|silo| !silo.sandboxed && silo.mode.registry.contains(RegistryMode::PROXY))
        .unwrap_or(false)
}

pub fn enforce_registry_lookup_for_current_task() -> Result<(), SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    if is_admin_task(&task) {
        return Ok(());
    }
    let mgr = SILO_MANAGER.lock();
    let silo_id = mgr
        .silo_for_task(task.id)
        .ok_or(SyscallError::PermissionDenied)?;
    let silo = mgr.get(silo_id)?;
    if silo.sandboxed {
        return Err(SyscallError::PermissionDenied);
    }
    if silo.mode.registry.contains(RegistryMode::LOOKUP) {
        Ok(())
    } else {
        Err(SyscallError::PermissionDenied)
    }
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
    let mgr = SILO_MANAGER.lock();
    if let Some(silo_id) = mgr.silo_for_task(task.id) {
        if let Ok(silo) = mgr.get(silo_id) {
            if !silo.sandboxed
                && matches!(
                    silo.family,
                    StrateFamily::SYS | StrateFamily::DRV | StrateFamily::NET
                )
            {
                return Ok(());
            }
        }
    }
    drop(mgr);
    let caps = unsafe { &*task.process.capabilities.get() };
    let required = CapPermissions {
        read: false,
        write: true,
        execute: false,
        grant: false,
        revoke: false,
    };
    if caps.has_resource_type_with_permissions(ResourceType::Console, required) {
        Ok(())
    } else {
        Err(SyscallError::PermissionDenied)
    }
}

/// Performs the sys silo event next operation.
pub fn sys_silo_event_next(_event_ptr: u64) -> Result<u64, SyscallError> {
    require_silo_admin()?;
    if _event_ptr == 0 {
        return Err(SyscallError::Fault);
    }

    let event = {
        let mut mgr = SILO_MANAGER.lock();
        mgr.events.pop_front()
    };

    let event = match event {
        Some(e) => e,
        None => return Err(SyscallError::Again),
    };

    const EVT_SIZE: usize = core::mem::size_of::<SiloEvent>();
    let user = UserSliceWrite::new(_event_ptr, EVT_SIZE)?;
    let src =
        unsafe { core::slice::from_raw_parts(&event as *const SiloEvent as *const u8, EVT_SIZE) };
    user.copy_from(src);
    Ok(0)
}

/// Performs the sys silo suspend operation.
pub fn sys_silo_suspend(handle: u64) -> Result<u64, SyscallError> {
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
    let tasks = {
        let mut mgr = SILO_MANAGER.lock();
        let silo = mgr.get_mut(silo_id)?;
        match silo.state {
            SiloState::Running => {
                silo.state = SiloState::Paused;
                silo.tasks.clone()
            }
            _ => return Err(SyscallError::InvalidArgument),
        }
    };

    for tid in &tasks {
        crate::process::suspend_task(*tid);
    }

    let mut mgr = SILO_MANAGER.lock();
    mgr.push_event(SiloEvent {
        silo_id: silo_id.into(),
        kind: SiloEventKind::Paused,
        _pad: 0,
        data0: 0,
        data1: 0,
        tick: crate::process::scheduler::ticks(),
    });

    Ok(0)
}

/// Performs the sys silo resume operation.
pub fn sys_silo_resume(handle: u64) -> Result<u64, SyscallError> {
    require_silo_admin()?;
    let required = CapPermissions {
        read: false,
        write: false,
        execute: true,
        grant: false,
        revoke: false,
    };
    let silo_id = resolve_silo_handle(handle, required)?;

    let tasks = {
        let mut mgr = SILO_MANAGER.lock();
        let silo = mgr.get_mut(silo_id)?;
        match silo.state {
            SiloState::Paused => {
                silo.state = SiloState::Running;
                silo.tasks.clone()
            }
            _ => return Err(SyscallError::InvalidArgument),
        }
    };

    // Same lock-ordering pattern as sys_silo_suspend (see note there).
    for tid in &tasks {
        crate::process::resume_task(*tid);
    }

    let mut mgr = SILO_MANAGER.lock();
    mgr.push_event(SiloEvent {
        silo_id: silo_id.into(),
        kind: SiloEventKind::Resumed,
        _pad: 0,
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
    let (silo_id, tasks) = {
        let mut mgr = SILO_MANAGER.lock();
        let silo_id = resolve_selector_to_silo_id(selector, &mgr)?;
        let silo = mgr.get_mut(silo_id)?;
        match silo.state {
            SiloState::Running => {
                silo.state = SiloState::Paused;
                let t = silo.tasks.clone();
                (silo_id, t)
            }
            _ => return Err(SyscallError::InvalidArgument),
        }
    };
    for tid in &tasks {
        crate::process::suspend_task(*tid);
    }
    let mut mgr = SILO_MANAGER.lock();
    mgr.push_event(SiloEvent {
        silo_id: silo_id.into(),
        kind: SiloEventKind::Paused,
        _pad: 0,
        data0: 0,
        data1: 0,
        tick: crate::process::scheduler::ticks(),
    });
    Ok(silo_id)
}

pub fn kernel_resume_silo(selector: &str) -> Result<u32, SyscallError> {
    let (silo_id, tasks) = {
        let mut mgr = SILO_MANAGER.lock();
        let silo_id = resolve_selector_to_silo_id(selector, &mgr)?;
        let silo = mgr.get_mut(silo_id)?;
        match silo.state {
            SiloState::Paused => {
                silo.state = SiloState::Running;
                let t = silo.tasks.clone();
                (silo_id, t)
            }
            _ => return Err(SyscallError::InvalidArgument),
        }
    };
    for tid in &tasks {
        crate::process::resume_task(*tid);
    }
    let mut mgr = SILO_MANAGER.lock();
    mgr.push_event(SiloEvent {
        silo_id: silo_id.into(),
        kind: SiloEventKind::Resumed,
        _pad: 0,
        data0: 0,
        data1: 0,
        tick: crate::process::scheduler::ticks(),
    });
    Ok(silo_id)
}

pub fn silo_detail_snapshot(selector: &str) -> Result<SiloDetailSnapshot, SyscallError> {
    let mgr = SILO_MANAGER.lock();
    let silo_id = resolve_selector_to_silo_id(selector, &mgr)?;
    let s = mgr.get(silo_id)?;
    let tasks = s.tasks.clone();
    let label = s.strate_label.clone();
    let mut detail = SiloDetailSnapshot {
        base: SiloSnapshot {
            id: s.id.sid,
            tier: s.id.tier,
            name: String::from(s.name.as_ref()),
            strate_label: s.strate_label.as_deref().map(String::from),
            state: s.state,
            task_count: s.tasks.len(),
            runtime_strates: Vec::new(),
            mem_usage_bytes: s.memory_account.used(),
            mem_min_bytes: s.config.mem_min,
            mem_max_bytes: s.config.mem_max,
            mode: s.config.mode,
            graphics_flags: s.config.flags
                & (SILO_FLAG_GRAPHICS
                    | SILO_FLAG_WEBRTC_NATIVE
                    | SILO_FLAG_GRAPHICS_READ_ONLY
                    | SILO_FLAG_WEBRTC_TURN_FORCE),
            graphics_max_sessions: s.config.graphics_max_sessions,
            graphics_session_ttl_sec: s.config.graphics_session_ttl_sec,
        },
        family: s.family,
        sandboxed: s.sandboxed,
        cpu_shares: s.config.cpu_shares,
        cpu_affinity_mask: s.config.cpu_affinity_mask,
        max_tasks: s.config.max_tasks,
        task_ids: s.tasks.iter().map(|t| t.as_u64()).collect(),
        unveil_rules: s
            .unveil_rules
            .iter()
            .map(|r| {
                let bits = (if r.rights.read { 4 } else { 0 })
                    | (if r.rights.write { 2 } else { 0 })
                    | (if r.rights.execute { 1 } else { 0 });
                (r.path.clone(), bits)
            })
            .collect(),
        granted_caps_count: s.granted_caps.len(),
        cpu_features_required: s.config.cpu_features_required,
        cpu_features_allowed: s.config.cpu_features_allowed,
        xcr0_mask: s.config.xcr0_mask,
        graphics_flags: s.config.flags
            & (SILO_FLAG_GRAPHICS
                | SILO_FLAG_WEBRTC_NATIVE
                | SILO_FLAG_GRAPHICS_READ_ONLY
                | SILO_FLAG_WEBRTC_TURN_FORCE),
        graphics_max_sessions: s.config.graphics_max_sessions,
        graphics_session_ttl_sec: s.config.graphics_session_ttl_sec,
    };
    drop(mgr);
    detail.base.runtime_strates = runtime_strate_names(&tasks, label.as_deref());
    Ok(detail)
}

pub fn list_events_snapshot() -> Vec<SiloEventSnapshot> {
    let mgr = SILO_MANAGER.lock();
    mgr.events
        .iter()
        .map(|e| SiloEventSnapshot {
            silo_id: e.silo_id,
            kind: e.kind,
            data0: e.data0,
            data1: e.data1,
            tick: e.tick,
        })
        .collect()
}

pub fn list_events_for_silo(selector: &str) -> Result<Vec<SiloEventSnapshot>, SyscallError> {
    let mgr = SILO_MANAGER.lock();
    let silo_id = resolve_selector_to_silo_id(selector, &mgr)?;
    let sid64 = silo_id as u64;
    Ok(mgr
        .events
        .iter()
        .filter(|e| e.silo_id == sid64)
        .map(|e| SiloEventSnapshot {
            silo_id: e.silo_id,
            kind: e.kind,
            data0: e.data0,
            data1: e.data1,
            tick: e.tick,
        })
        .collect())
}

pub fn kernel_pledge_silo(selector: &str, mode_val: u16) -> Result<(u16, u16), SyscallError> {
    let new_mode = OctalMode::from_octal(mode_val);
    let mut mgr = SILO_MANAGER.lock();
    let silo_id = resolve_selector_to_silo_id(selector, &mgr)?;
    let silo = mgr.get_mut(silo_id)?;
    let old_raw = mode_bits(&silo.mode);
    silo.mode.pledge(new_mode)?;
    let new_raw = mode_bits(&silo.mode);
    silo.config.mode = new_raw;
    Ok((old_raw, new_raw))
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
    // Lexical normalization only: this does not resolve symlinks, so callers
    // must supply canonical paths (admin/shell normally do).
    let path = normalize_unveil_path(path)?;
    let mut mgr = SILO_MANAGER.lock();
    let silo_id = resolve_selector_to_silo_id(selector, &mgr)?;
    let silo = mgr.get_mut(silo_id)?;
    if silo.unveil_locked {
        log::warn!(
            "[silo] unveil denied: sid={} is sandboxed/pledged, path='{}'",
            silo_id,
            path
        );
        return Err(SyscallError::PermissionDenied);
    }
    if let Some(rule) = silo.unveil_rules.iter_mut().find(|r| r.path == path) {
        // Never replace: intersect so an existing exact rule cannot widen.
        rule.rights = rights.intersect(rule.rights);
    } else {
        if silo
            .unveil_rules
            .push(UnveilRule {
                path: String::from(path),
                rights,
            })
            .is_err()
        {
            log::warn!("[silo] unveil_rules full (capacity=128), rule dropped");
        }
    }
    Ok(silo_id)
}

pub fn kernel_sandbox_silo(selector: &str) -> Result<u32, SyscallError> {
    let mut mgr = SILO_MANAGER.lock();
    let silo_id = resolve_selector_to_silo_id(selector, &mgr)?;
    let silo = mgr.get_mut(silo_id)?;
    silo.sandboxed = true;
    silo.unveil_locked = true;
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
    SILO_MANAGER.lock().silo_for_task(task_id)
}

/// Append data to a silo's output ring buffer (called from `sys_debug_log`).
pub fn silo_output_write(silo_id: u32, data: &[u8]) {
    let mut mgr = SILO_MANAGER.lock();
    if let Ok(silo) = mgr.get_mut(silo_id) {
        let buf = silo
            .output_buf
            .get_or_insert_with(|| Box::new(SiloOutputBuf::new()));
        buf.push(data);
    }
}

/// Drain the output buffer for a silo, returning accumulated bytes.
pub fn silo_output_drain(selector: &str) -> Result<Vec<u8>, SyscallError> {
    let mut mgr = SILO_MANAGER.lock();
    let silo_id = resolve_selector_to_silo_id(selector, &mgr)?;
    let silo = mgr.get_mut(silo_id)?;
    let mut buf = match silo.output_buf.take() {
        Some(buf) => buf,
        None => return Ok(Vec::new()),
    };
    let out = buf.drain();
    silo.output_buf = Some(buf);
    Ok(out)
}

/// Dynamically adjust resource quotas for a silo.
///
/// `key` can be: `mem_max`, `mem_min`, `max_tasks`, `cpu_shares`.
/// Values are parsed as u64 (bytes for memory, count otherwise).
pub fn kernel_limit_silo(selector: &str, key: &str, value: u64) -> Result<u32, SyscallError> {
    let mut mgr = SILO_MANAGER.lock();
    let silo_id = resolve_selector_to_silo_id(selector, &mgr)?;
    let silo = mgr.get_mut(silo_id)?;
    let mut next_mem_min = silo.config.mem_min;
    let mut next_mem_max = silo.config.mem_max;
    let mut next_max_tasks = silo.config.max_tasks;
    let mut next_cpu_shares = silo.config.cpu_shares;
    let mut next_cpu_quota = silo.config.cpu_quota_us;
    let mut next_cpu_period = silo.config.cpu_period_us;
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
            if value != 0
                && !(crate::process::scheduler::silo_cpu::MIN_SHARES as u64
                    ..=crate::process::scheduler::silo_cpu::MAX_SHARES as u64)
                    .contains(&value)
            {
                return Err(SyscallError::InvalidArgument);
            }
            next_cpu_shares = value as u32;
        }
        "cpu_quota_us" => next_cpu_quota = value,
        "cpu_period_us" => next_cpu_period = value,
        _ => return Err(SyscallError::InvalidArgument),
    }
    if next_mem_max != 0 && next_mem_min > next_mem_max {
        return Err(SyscallError::InvalidArgument);
    }
    if next_cpu_quota != 0 && next_cpu_period == 0 {
        return Err(SyscallError::InvalidArgument);
    }
    if next_cpu_period != 0
        && !(crate::process::scheduler::silo_cpu::MIN_PERIOD_US
            ..=crate::process::scheduler::silo_cpu::MAX_PERIOD_US)
            .contains(&next_cpu_period)
    {
        return Err(SyscallError::InvalidArgument);
    }
    if next_cpu_quota != 0 && next_cpu_quota < crate::process::scheduler::silo_cpu::MIN_QUOTA_US {
        return Err(SyscallError::InvalidArgument);
    }
    if let Some(path) = silo.cgroup_path.clone() {
        let limits = cgroup::CgroupLimits {
            mem_max: next_mem_max,
            cpu_shares: next_cpu_shares,
            cpu_quota_us: next_cpu_quota,
            cpu_period_us: next_cpu_period,
            max_tasks: next_max_tasks,
        };
        silo.cgroup_tree.set_limits(&path, limits)?;
        let effective = silo.cgroup_tree.effective_limits(&path)?;
        next_mem_max = effective.mem_max;
        next_max_tasks = effective.max_tasks;
        next_cpu_shares = effective.cpu_shares;
        next_cpu_quota = effective.cpu_quota_us;
        next_cpu_period = effective.cpu_period_us;
        if next_mem_max != 0 && next_mem_min > next_mem_max {
            return Err(SyscallError::InvalidArgument);
        }
    }
    silo.memory_account.set_max(next_mem_max)?;
    silo.config.mem_min = next_mem_min;
    silo.config.mem_max = next_mem_max;
    silo.config.max_tasks = next_max_tasks;
    silo.config.cpu_shares = next_cpu_shares;
    silo.config.cpu_quota_us = next_cpu_quota;
    silo.config.cpu_period_us = next_cpu_period;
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
    let (silo_id, tasks) = {
        let mut mgr = SILO_MANAGER.lock();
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
        {
            if let Ok(silo) = mgr.get_mut(silo_id) {
                silo.state = SiloState::Crashed;
                tasks = silo.tasks.clone();
                silo.event_seq = silo.event_seq.wrapping_add(1);
            }
        }
        mgr.push_event(SiloEvent {
            silo_id: silo_id.into(),
            kind: SiloEventKind::Crashed,
            _pad: 0,
            data0: pack_fault(reason, subcode),
            data1: extra,
            tick: crate::process::scheduler::ticks(),
        });
        (silo_id, tasks)
    };

    // A crashed silo must not keep DMA mappings alive. The IOMMU layer takes
    // its own locks, so revoke only after SILO_MANAGER has been released.
    // Idempotent, so racing `on_task_terminated` may revoke twice.
    crate::hardware::iommu::revoke_owner(silo_id);

    for tid in &tasks {
        crate::process::kill_task(*tid);
    }
    if !tasks.contains(&task_id) {
        crate::process::kill_task(task_id);
    }
}
