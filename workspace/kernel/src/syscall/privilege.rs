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
//! Action privilege syscalls (`SYS_PRIV_*`, block 612-615).
//!
//! Privileges gate operations independently of object capabilities. The
//! calling task can inspect its four sets, raise permitted privileges into
//! the effective set, lower effective privileges, or permanently revoke
//! privileges (and their descendants) from every set.

use super::error::SyscallError;
use crate::{
    audit::{log, AuditCategory},
    kstat::{KstatKey, KERNEL_KSTATS},
    memory::{UserSliceRead, UserSliceWrite},
    privilege::{Privilege, PrivilegeSet, PrivilegeState},
    process::current_task_clone,
    silo::task_silo_id,
};
use alloc::format;
use core::sync::atomic::Ordering;
use strat9_abi::data::{PrivilegeMask, PrivilegeStateData};

const MASK_BYTES: usize = core::mem::size_of::<PrivilegeMask>();

fn bump(statistic: &str) {
    let _ = KERNEL_KSTATS
        .lock()
        .add_u64(KstatKey::new("privilege", 0, "syscalls"), statistic, 1);
}

fn parse_mask(buf: &[u8; MASK_BYTES]) -> PrivilegeSet {
    let mut words = [0u64; 4];
    for (index, word) in words.iter_mut().enumerate() {
        let start = index * 8;
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(&buf[start..start + 8]);
        *word = u64::from_le_bytes(bytes);
    }
    PrivilegeSet::from_raw(words)
}

fn read_mask(mask_ptr: u64) -> Result<PrivilegeSet, SyscallError> {
    let user = UserSliceRead::new(mask_ptr, MASK_BYTES)?;
    let mut buf = [0u8; MASK_BYTES];
    if user.copy_to(&mut buf) != MASK_BYTES {
        return Err(SyscallError::Fault);
    }
    Ok(parse_mask(&buf))
}

fn task_silo(task: &crate::process::Task) -> u32 {
    task_silo_id(task.id)
        .or_else(|| {
            let id = task.silo_id.load(Ordering::Relaxed);
            (id != 0).then_some(id)
        })
        .unwrap_or(0)
}

/// Records a privilege denial in the audit trail.
pub fn audit_denied(task: &crate::process::Task, privilege: Privilege, syscall: &str) {
    let silo = task_silo(task);
    log(
        AuditCategory::Security,
        task.pid,
        silo,
        format!(
            "privilege {} denied to {} ({})",
            privilege.name(),
            syscall,
            task.pid
        ),
    );
    bump("denied");
    let mut detail = [0u8; 8];
    detail[0..4].copy_from_slice(&(privilege.index() as u32).to_le_bytes());
    crate::errlog::KERNEL_ERRORS.record(crate::errlog::ErrorRecord::with_detail(
        crate::errlog::events::ACCESS_DENIED,
        crate::sync::scheduler_clock_ns(),
        0,
        task.id.as_u64(),
        &detail,
    ));
}

/// Checks that the calling task effectively holds `privilege`.
///
/// On denial, records an audit entry and returns `PermissionDenied`.
pub fn require_privilege(privilege: Privilege, syscall: &str) -> Result<(), SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    if task.has_privilege(privilege) {
        return Ok(());
    }
    audit_denied(&task, privilege, syscall);
    Err(SyscallError::PermissionDenied)
}

/// `SYS_PRIV_QUERY(612)`: copy the calling task's privilege state to
/// `out_ptr` (`PrivilegeStateData`, 128 bytes).
pub fn sys_priv_query(out_ptr: u64) -> Result<u64, SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    let state = task.privilege_state();
    let data = PrivilegeStateData {
        effective: state.effective().as_raw(),
        permitted: state.permitted().as_raw(),
        inheritable: state.inheritable().as_raw(),
        limit: state.limit().as_raw(),
    };
    let out = UserSliceWrite::new(out_ptr, core::mem::size_of::<PrivilegeStateData>())?;
    let raw = unsafe {
        core::slice::from_raw_parts(
            &data as *const PrivilegeStateData as *const u8,
            core::mem::size_of::<PrivilegeStateData>(),
        )
    };
    if out.copy_from(raw) != raw.len() {
        return Err(SyscallError::Fault);
    }
    Ok(0)
}

/// `SYS_PRIV_RAISE(613)`: move permitted privileges into the effective set.
pub fn sys_priv_raise(mask_ptr: u64) -> Result<u64, SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    let mask = read_mask(mask_ptr)?;
    match task.with_privileges(|state| state.raise(&mask)) {
        Ok(()) => {
            bump("raise");
            Ok(0)
        }
        Err(_) => {
            for privilege in mask.iter() {
                audit_denied(&task, privilege, "priv_raise");
            }
            Err(SyscallError::PermissionDenied)
        }
    }
}

/// `SYS_PRIV_LOWER(614)`: remove privileges from the effective set only.
pub fn sys_priv_lower(mask_ptr: u64) -> Result<u64, SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    let mask = read_mask(mask_ptr)?;
    task.with_privileges(|state| state.lower(&mask));
    bump("lower");
    Ok(0)
}

/// `SYS_PRIV_DROP(615)`: permanently revoke privileges and descendants from
/// every set.
pub fn sys_priv_drop(mask_ptr: u64) -> Result<u64, SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    let mask = read_mask(mask_ptr)?;
    let silo = task_silo(&task);
    task.with_privileges(|state| state.revoke(&mask));
    bump("drop");
    let dropped = mask.closure();
    if !dropped.is_empty() {
        log(
            AuditCategory::Security,
            task.pid,
            silo,
            format!("privileges dropped: {}", dropped),
        );
    }
    Ok(0)
}

/// Reports whether the calling task holds `privilege` without recording an
/// audit event (used by syscall dispatch guards).
pub fn has_privilege(privilege: Privilege) -> bool {
    current_task_clone()
        .map(|task| task.has_privilege(privilege))
        .unwrap_or(false)
}

/// Decodes a 128-byte state payload (used by tests and diagnostics).
pub fn encode_state(state: &PrivilegeState) -> PrivilegeStateData {
    PrivilegeStateData {
        effective: state.effective().as_raw(),
        permitted: state.permitted().as_raw(),
        inheritable: state.inheritable().as_raw(),
        limit: state.limit().as_raw(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::privilege::FilePrivileges;

    #[test]
    fn mask_round_trips_through_bytes() {
        let set = PrivilegeSet::from_privileges(&[
            Privilege::RawIo,
            Privilege::NetworkRaw,
            Privilege::StorageSnapshot,
        ]);
        let mut buf = [0u8; MASK_BYTES];
        for (index, word) in set.as_raw().iter().enumerate() {
            buf[index * 8..index * 8 + 8].copy_from_slice(&word.to_le_bytes());
        }
        let parsed = parse_mask(&buf);
        assert_eq!(parsed, set);
        assert!(parsed.contains(Privilege::RawIo));
        assert!(!parsed.contains(Privilege::Time));
    }

    #[test]
    fn state_encoding_matches_abi_layout() {
        let state = PrivilegeState::new(
            PrivilegeSet::single(Privilege::Mount),
            PrivilegeSet::single(Privilege::Mount),
            PrivilegeSet::EMPTY,
            PrivilegeSet::single(Privilege::FsAdmin),
        )
        .unwrap();
        let encoded = encode_state(&state);
        assert_eq!(encoded.effective, state.effective().as_raw());
        assert_eq!(encoded.permitted, state.permitted().as_raw());
        assert_eq!(encoded.inheritable, state.inheritable().as_raw());
        assert_eq!(encoded.limit, state.limit().as_raw());
        assert_eq!(core::mem::size_of::<PrivilegeStateData>(), 128);
        assert_eq!(core::mem::size_of::<PrivilegeMask>(), 32);
    }

    #[test]
    fn exec_policy_round_trip_is_stable() {
        let state = PrivilegeState::unconfined();
        let next = state.exec(&FilePrivileges::NONE).unwrap();
        assert!(next.effective().is_empty());
        assert!(next.permitted().is_empty());
        assert_eq!(next.limit(), PrivilegeSet::full());
    }
}
