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

//! Per-process seccomp user-notification listener state.
//!
//! Each filter installed with `SECCOMP_FILTER_FLAG_NEW_LISTENER` owns an
//! independent [`SeccompListener`]. When a syscall evaluates to
//! `SECCOMP_RET_USER_NOTIF`, the target task queues a notification on the
//! matching (most recently installed) filter's listener, blocks, and the
//! listener receives it through `SECCOMP_IOCTL_NOTIF_RECV`, replies through
//! `SECCOMP_IOCTL_NOTIF_SEND`, validates ids with
//! `SECCOMP_IOCTL_NOTIF_ID_VALID`, or injects a file descriptor into the
//! target task through `SECCOMP_IOCTL_NOTIF_ADDFD`. Closing one listener only
//! cancels notifications of its own filter; other listeners keep working.

use alloc::{collections::BTreeMap, sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use strat9_abi::linux::{
    SeccompData, SeccompNotifAddfd, SeccompNotifResp, SECCOMP_ADDFD_FLAG_SEND,
    SECCOMP_ADDFD_FLAG_SETFD, SECCOMP_USER_NOTIF_FLAG_CONTINUE,
};

use crate::{
    process::TaskId,
    sync::{SpinLock, WaitQueue},
    syscall::error::SyscallError,
};

const O_CLOEXEC_LINUX: u32 = 0o2000000;

/// Result of one seccomp user notification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeccompNotifResult {
    /// Continue executing the syscall normally.
    Continue,
    /// Return this raw value (negative errno or non-negative success value).
    Return(i64),
}

/// One installed seccomp BPF filter (program plus optional listener).
#[derive(Clone)]
pub struct SeccompFilter {
    pub program: Vec<u8>,
    pub listener: Option<Arc<SeccompListener>>,
}

impl SeccompFilter {
    pub fn new(program: Vec<u8>, listener: Option<Arc<SeccompListener>>) -> Self {
        Self { program, listener }
    }
}

enum NotificationState {
    Pending,
    Responded(SeccompNotifResult),
    Canceled,
}

/// One pending notification for a blocked target task.
pub struct SeccompNotification {
    pub id: u64,
    pub pid: u32,
    pub target_task_id: TaskId,
    pub data: SeccompData,
    state: SpinLock<NotificationState>,
    done: WaitQueue,
}

impl SeccompNotification {
    fn new(id: u64, target_task_id: TaskId, pid: u32, data: SeccompData) -> Arc<Self> {
        Arc::new(Self {
            id,
            pid,
            target_task_id,
            data,
            state: SpinLock::new(NotificationState::Pending),
            done: WaitQueue::new(),
        })
    }

    /// Block until the listener replies or closes.
    pub fn wait(&self) -> SeccompNotifResult {
        let fallback = SeccompNotifResult::Return(SyscallError::NotImplemented.to_raw() as i64);
        self.done
            .wait_until_deadline(None, || {
                let state = self.state.lock();
                match *state {
                    NotificationState::Pending => None,
                    NotificationState::Responded(result) => Some(result),
                    NotificationState::Canceled => Some(fallback),
                }
            })
            .unwrap_or(fallback)
    }

    fn respond(&self, result: SeccompNotifResult) -> bool {
        let mut state = self.state.lock();
        if matches!(*state, NotificationState::Pending) {
            *state = NotificationState::Responded(result);
            drop(state);
            self.done.wake_all();
            true
        } else {
            false
        }
    }

    fn cancel(&self) {
        let mut state = self.state.lock();
        if matches!(*state, NotificationState::Pending) {
            *state = NotificationState::Canceled;
            drop(state);
            self.done.wake_all();
        }
    }
}

/// Per-filter seccomp user-notification listener.
pub struct SeccompListener {
    pending: SpinLock<Vec<Arc<SeccompNotification>>>,
    active: SpinLock<BTreeMap<u64, Arc<SeccompNotification>>>,
    recv_wait: WaitQueue,
    next_id: AtomicU64,
    closed: AtomicBool,
}

impl SeccompListener {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            pending: SpinLock::new(Vec::new()),
            active: SpinLock::new(BTreeMap::new()),
            recv_wait: WaitQueue::new(),
            next_id: AtomicU64::new(1),
            closed: AtomicBool::new(false),
        })
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// Queue a notification and block the target until the listener responds.
    /// Returns `None` when the listener has been closed (fail with `ENOSYS`).
    pub fn submit_and_wait(
        &self,
        target_task_id: TaskId,
        pid: u32,
        data: SeccompData,
    ) -> Option<SeccompNotifResult> {
        if self.closed.load(Ordering::Acquire) {
            return None;
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let notif = SeccompNotification::new(id, target_task_id, pid, data);
        self.pending.lock().push(notif.clone());
        self.recv_wait.wake_all();
        crate::process::linux_socket::unix_wake_waiters();
        Some(notif.wait())
    }

    /// Pop the next notification, blocking until one arrives.
    pub fn recv(&self) -> Result<Arc<SeccompNotification>, SyscallError> {
        let outcome = self.recv_wait.wait_until_deadline(None, || {
            let notif = {
                let mut pending = self.pending.lock();
                if pending.is_empty() {
                    None
                } else {
                    Some(pending.remove(0))
                }
            };
            if let Some(notif) = notif {
                self.active.lock().insert(notif.id, notif.clone());
                return Some(Ok(notif));
            }
            if self.closed.load(Ordering::Acquire) {
                return Some(Err(SyscallError::BadHandle));
            }
            if crate::process::has_pending_signals() {
                return Some(Err(SyscallError::Interrupted));
            }
            None
        });
        match outcome {
            Some(result) => result,
            None => Err(SyscallError::Interrupted),
        }
    }

    /// Deliver the listener's reply to the blocked target task.
    pub fn send_response(&self, resp: SeccompNotifResp) -> Result<(), SyscallError> {
        if resp.flags & !SECCOMP_USER_NOTIF_FLAG_CONTINUE != 0 {
            return Err(SyscallError::InvalidArgument);
        }
        let notif = self
            .active
            .lock()
            .remove(&resp.id)
            .ok_or(SyscallError::NotFound)?;
        let result = if resp.flags & SECCOMP_USER_NOTIF_FLAG_CONTINUE != 0 {
            SeccompNotifResult::Continue
        } else if resp.error != 0 {
            SeccompNotifResult::Return(resp.error as i64)
        } else {
            SeccompNotifResult::Return(resp.val)
        };
        if notif.respond(result) {
            Ok(())
        } else {
            Err(SyscallError::NotFound)
        }
    }

    /// Install a duplicate of the listener's `srcfd` into the target task of
    /// notification `id`. Returns the remote fd number.
    pub fn addfd(
        &self,
        caller: &Arc<crate::process::Task>,
        req: SeccompNotifAddfd,
    ) -> Result<u32, SyscallError> {
        let allowed = SECCOMP_ADDFD_FLAG_SETFD | SECCOMP_ADDFD_FLAG_SEND;
        if req.flags & !allowed != 0
            || req.newfd_flags & !O_CLOEXEC_LINUX != 0
            || (req.newfd != 0 && req.flags & SECCOMP_ADDFD_FLAG_SETFD == 0)
        {
            return Err(SyscallError::InvalidArgument);
        }
        let setfd = req.flags & SECCOMP_ADDFD_FLAG_SETFD != 0;
        if setfd && req.newfd as usize >= crate::vfs::fd::MAX_FDS {
            return Err(SyscallError::InvalidArgument);
        }
        let notif = self
            .active
            .lock()
            .get(&req.id)
            .cloned()
            .ok_or(SyscallError::NotFound)?;
        let target_task =
            crate::process::get_task_by_id(notif.target_task_id).ok_or(SyscallError::NotFound)?;
        let cloexec = req.newfd_flags & O_CLOEXEC_LINUX != 0;
        let dest = if setfd { Some(req.newfd) } else { None };
        let new_fd = match crate::syscall::linux_socket::duplicate_socket_to_process(
            caller,
            &target_task.process,
            req.srcfd,
            dest,
            cloexec,
        )? {
            Some(fd) => fd,
            None => duplicate_vfs_fd(caller, &target_task.process, req.srcfd, dest, cloexec)?,
        };
        if req.flags & SECCOMP_ADDFD_FLAG_SEND != 0 {
            let removed = self
                .active
                .lock()
                .remove(&req.id)
                .ok_or(SyscallError::NotFound)?;
            if !removed.respond(SeccompNotifResult::Return(new_fd as i64)) {
                return Err(SyscallError::NotFound);
            }
        }
        Ok(new_fd)
    }

    /// True while the notification id is still awaiting a response.
    pub fn id_valid(&self, id: u64) -> bool {
        self.active.lock().contains_key(&id)
    }

    /// Readiness for `poll`/`epoll` on the listener fd.
    pub fn has_pending_notification(&self) -> bool {
        !self.pending.lock().is_empty()
    }

    /// Close the listener, canceling pending and active notifications.
    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
        let pending = {
            let mut list = self.pending.lock();
            core::mem::take(&mut *list)
        };
        let active = {
            let mut map = self.active.lock();
            let mut out = Vec::new();
            for (_, notif) in map.iter() {
                out.push(notif.clone());
            }
            map.clear();
            out
        };
        for notif in pending {
            notif.cancel();
        }
        for notif in active {
            notif.cancel();
        }
        self.recv_wait.wake_all();
        crate::process::linux_socket::unix_wake_waiters();
    }
}

fn cleanup_target_socket(process: &Arc<crate::process::process::Process>, fd: u32) {
    let old = process.linux_sockets.lock().remove(fd);
    if let Some(slot) = old {
        if let Some(real) = slot.real_fd {
            let _ = process.fd_table.lock().remove(real);
        }
    }
}

fn duplicate_vfs_fd(
    caller: &Arc<crate::process::Task>,
    target_process: &Arc<crate::process::process::Process>,
    src_fd: u32,
    dest: Option<u32>,
    cloexec: bool,
) -> Result<u32, SyscallError> {
    let file = { caller.process.fd_table.lock().get(src_fd)? };
    if let Some(fd) = dest {
        cleanup_target_socket(target_process, fd);
    }
    let mut table = target_process.fd_table.lock();
    if let Some(fd) = dest {
        let replaced = table.try_insert_at_with_flags(fd, file, cloexec)?;
        drop(table);
        drop(replaced);
        Ok(fd)
    } else {
        let new_fd = table.try_insert_with_flags(file, cloexec)?;
        drop(table);
        Ok(new_fd)
    }
}

/// Look up a listener fd in the current process table.
pub fn listener_for_fd(fd: u32) -> Option<Arc<SeccompListener>> {
    let task = crate::process::current_task_clone()?;
    let fds = task.process.seccomp_listener_fds.lock();
    fds.iter()
        .find(|(candidate, _)| *candidate == fd)
        .map(|(_, listener)| listener.clone())
}

/// Remove and close a listener fd, returning `None` when `fd` is not one.
pub fn close_listener_fd(fd: u32) -> Option<Result<u64, SyscallError>> {
    let task = crate::process::current_task_clone()?;
    let listener = {
        let mut fds = task.process.seccomp_listener_fds.lock();
        let pos = fds.iter().position(|(candidate, _)| *candidate == fd)?;
        fds.remove(pos).1
    };
    listener.close();
    Some(crate::vfs::sys_close(fd).map(|_| 0))
}

/// Listener readiness for a poll/epoll mask.
pub fn listener_events(fd: u32, interested: bool) -> Option<bool> {
    let listener = listener_for_fd(fd)?;
    Some(interested && listener.has_pending_notification())
}
