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

//! IPC call/reply support : both synchronous (blocking) and async (ring-based).
//!
//! # Design  concept
//!
//! -  `ReplyTarget::Sync` is analogous to an seL4 endpoint call+reply
//! -  `ReplyTarget::AsyncRing` combines both: the ring *is* the completion port
//! -   Send/Receive/Reply : exactly our sync `wait_for_reply`/`deliver_reply`
//! -   The CQE `user_data` correlates the reply to the original submission

use super::message::IpcMessage;
use crate::{
    async_io::{complete::push_completion_for_ring, ring::find_ring},
    memory::AddressSpace,
    process::TaskId,
    sync::{SpinLock, WaitQueue},
};
use alloc::{collections::BTreeMap, sync::Arc, vec::Vec};

// ===========================================================================
// ReplyTarget : where to route the reply
// ===========================================================================

/// Describes how to deliver a reply once the server responds.
enum ReplyTarget {
    Sync {
        msg: Option<IpcMessage>,
        waitq: Arc<WaitQueue>,
    },

    AsyncRing {
        ring_id: u64,
        user_data: u64,
        reply_buf: u64,
    },
}

struct ReplySlot {
    target: ReplyTarget,

    waiting_on: Option<TaskId>,
}

struct ReplyRegistry {
    slots: BTreeMap<TaskId, ReplySlot>,
}

impl ReplyRegistry {
    const fn new() -> Self {
        ReplyRegistry {
            slots: BTreeMap::new(),
        }
    }
}

static REPLIES: SpinLock<ReplyRegistry> = SpinLock::new(ReplyRegistry::new());

// ===========================================================================
// Helpers
// ===========================================================================

fn epipe_reply() -> IpcMessage {
    let mut err = IpcMessage::new(0x80);
    let epipe: u32 = 32;
    err.payload[0..4].copy_from_slice(&epipe.to_le_bytes());
    err
}

// ===========================================================================
// Public API
// ===========================================================================

/// Block the current task waiting for a reply message (synchronous call path).
///
/// The caller (via `SYS_IPC_CALL`) blocks on a `WaitQueue` until the server
/// calls `deliver_reply`.  Returns the reply message; returns an EPIPE error
/// if the slot was removed while waiting (server died).
pub fn wait_for_reply(task_id: TaskId, waiting_on: TaskId) -> IpcMessage {
    match wait_for_reply_deadline(task_id, waiting_on, None) {
        Some(msg) => msg,
        // `None` only happens when a deadline was supplied.
        None => epipe_reply(),
    }
}

/// Like [`wait_for_reply`], but gives up after `timeout_ns`.
///
/// Returns `None` on timeout. The reply slot is removed first, so a late
/// reply from the server is rejected instead of being delivered to a task
/// that has already moved on. Used for VFS metadata calls: a scheme server
/// that is dead, wedged or never recv's must not block its clients forever.
pub fn wait_for_reply_timeout(
    task_id: TaskId,
    waiting_on: TaskId,
    timeout_ns: u64,
) -> Option<IpcMessage> {
    let deadline = crate::sync::scheduler_clock_ns().saturating_add(timeout_ns);
    wait_for_reply_deadline(task_id, waiting_on, Some(deadline))
}

/// Like [`wait_for_reply`], but gives up at an absolute scheduler deadline.
///
/// `None` waits forever. This is the primitive used by timed IPC calls so a
/// single deadline can cover both the blocking send and the reply wait.
pub fn wait_for_reply_until(
    task_id: TaskId,
    waiting_on: TaskId,
    deadline_ns: Option<u64>,
) -> Option<IpcMessage> {
    wait_for_reply_deadline(task_id, waiting_on, deadline_ns)
}

/// Registers the reply slot of a synchronous call **before** the request is
/// sent.
///
/// A server may receive and answer the request immediately after the send, on
/// another CPU. Without a slot already in place the reply is rejected with
/// [`DeliverError::NoPendingCall`] and the caller then blocks forever (or
/// until its deadline). Returns [`DeliverError::NoPendingCall`] when the task
/// already owns a slot.
pub fn register_sync_call(task_id: TaskId, waiting_on: TaskId) -> Result<(), DeliverError> {
    let mut registry = REPLIES.lock();
    if registry.slots.contains_key(&task_id) {
        return Err(DeliverError::NoPendingCall);
    }
    registry.slots.insert(
        task_id,
        ReplySlot {
            target: ReplyTarget::Sync {
                msg: None,
                waitq: Arc::new(WaitQueue::new()),
            },
            waiting_on: Some(waiting_on),
        },
    );
    Ok(())
}

/// Removes the slot registered for a call that could not be sent.
///
/// Safe to call unconditionally between a successful registration and a
/// failed send: no message was delivered, so no reply can have arrived, and no
/// other thread of the task can own a slot meanwhile.
pub fn cancel_reply(task_id: TaskId) {
    let _ = REPLIES.lock().slots.remove(&task_id);
}

fn wait_for_reply_deadline(
    task_id: TaskId,
    waiting_on: TaskId,
    deadline_ns: Option<u64>,
) -> Option<IpcMessage> {
    let waitq = {
        let mut registry = REPLIES.lock();
        let slot = registry.slots.entry(task_id).or_insert_with(|| ReplySlot {
            target: ReplyTarget::Sync {
                msg: None,
                waitq: Arc::new(WaitQueue::new()),
            },
            waiting_on: Some(waiting_on),
        });
        let waitq = match &slot.target {
            ReplyTarget::Sync { waitq, .. } => Arc::clone(waitq),
            // An async-ring call owns this slot (`register_ring_call`): a
            // synchronous wait must neither overwrite its `waiting_on` nor
            // remove it below.
            ReplyTarget::AsyncRing { .. } => return Some(epipe_reply()),
        };
        slot.waiting_on = Some(waiting_on);
        waitq
    };

    let msg = waitq.wait_until_deadline(deadline_ns, || {
        // P2 fix: check for pending signals to avoid livelock.
        if crate::process::signal::has_pending_signals() {
            return Some(epipe_reply());
        }
        let mut registry = REPLIES.lock();
        match registry.slots.get_mut(&task_id) {
            Some(ReplySlot {
                target: ReplyTarget::Sync { msg, .. },
                ..
            }) => msg.take(),
            _ => Some(epipe_reply()),
        }
    });

    let mut registry = REPLIES.lock();
    // Only the synchronous slot created for this wait may be removed: an
    // async-ring call registered in the meantime owns its slot.
    if matches!(
        registry.slots.get(&task_id),
        Some(ReplySlot {
            target: ReplyTarget::Sync { .. },
            ..
        })
    ) {
        registry.slots.remove(&task_id);
    }
    msg
}

/// Register a pending ring-based `IpcCall` for `caller`.
///
/// When the server calls `deliver_reply(caller, msg)`, the kernel will:
///   - Copy `msg` into the caller's buffer at `reply_buf`.
///   - Push a CQE to the caller's ring with the given `user_data`.
///

pub fn register_ring_call(
    caller: TaskId,
    waiting_on: TaskId,
    ring_id: u64,
    user_data: u64,
    reply_buf: u64,
) -> Result<(), DeliverError> {
    let mut registry = REPLIES.lock();
    if registry.slots.contains_key(&caller) {
        // Never replace a slot: a pending synchronous call would lose its
        // reply, and two ring calls would leave one of them never completed.
        return Err(DeliverError::NoPendingCall);
    }
    registry.slots.insert(
        caller,
        ReplySlot {
            target: ReplyTarget::AsyncRing {
                ring_id,
                user_data,
                reply_buf,
            },
            waiting_on: Some(waiting_on),
        },
    );
    Ok(())
}

pub fn cancel_replies_waiting_on(dead_task: TaskId) {
    let mut actions = alloc::vec::Vec::new();

    {
        let mut registry = REPLIES.lock();
        let to_cancel: Vec<TaskId> = registry
            .slots
            .iter()
            .filter(|(_, slot)| slot.waiting_on == Some(dead_task))
            .map(|(id, _)| *id)
            .collect();

        for id in to_cancel {
            let slot = registry.slots.remove(&id);
            if let Some(slot) = slot {
                actions.push((id, slot.target));
            }
        }
    }

    for (_id, target) in actions {
        match target {
            ReplyTarget::Sync { waitq, .. } => {
                // Slot removed from registry; the blocked task's
                // wait_until closure will return epipe_reply() when it
                // can't find its slot.
                waitq.wake_all();
            }
            ReplyTarget::AsyncRing {
                ring_id, user_data, ..
            } => {
                push_completion_for_ring_by_id(ring_id, user_data, -32, 0);
            }
        }
    }
}

/// Removes the reply slot owned by a task that is exiting.
///
/// A slot is keyed by the waiting task. Task identifiers are never reused, so
/// a slot left behind by a dead waiter would leak forever, and a stale entry
/// could later be matched by a forged reply carrying that identifier.
pub fn cancel_replies_of(dead_task: TaskId) {
    let slot = REPLIES.lock().slots.remove(&dead_task);
    if let Some(slot) = slot {
        match slot.target {
            ReplyTarget::Sync { waitq, .. } => {
                waitq.wake_all();
            }
            ReplyTarget::AsyncRing {
                ring_id, user_data, ..
            } => push_completion_for_ring_by_id(ring_id, user_data, -32, 0),
        }
    }
}

/// Error returned by [`deliver_reply`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliverError {
    /// The target has no pending call awaiting a reply.
    NoPendingCall,
    /// The replying task is not the server the target is waiting on.
    /// Without this check, any process could forge replies into another
    /// process's blocked `SYS_IPC_CALL` (reply spoofing).
    NotResponder,
}

/// Check whether `responder` is authorized to reply to `target`.
///
/// Returns `Ok(())` if the authorization check passes, or the appropriate
/// `DeliverError` otherwise.  This is used by `sys_ipc_reply` to validate
/// authorization **before** performing handle transfer, preventing capability
/// injection into arbitrary processes.
pub fn check_authorization(responder: TaskId, target: TaskId) -> Result<(), DeliverError> {
    let registry = REPLIES.lock();
    let slot = registry
        .slots
        .get(&target)
        .ok_or(DeliverError::NoPendingCall)?;
    if slot.waiting_on != Some(responder) {
        return Err(DeliverError::NotResponder);
    }
    Ok(())
}

/// Deliver a reply message to the given task.
///
/// # Authorization
///
/// `responder` must match the `waiting_on` server recorded when the target
/// issued its call (`SYS_IPC_CALL` records the port owner). Replies from
/// any other task are rejected with [`DeliverError::NotResponder`] :
/// otherwise any process able to guess a blocked task id could inject
/// forged responses into its RPCs.
pub fn deliver_reply(
    responder: TaskId,
    target: TaskId,
    msg: IpcMessage,
) -> Result<(), DeliverError> {
    let mut registry = REPLIES.lock();

    // Fast path: look up the slot without inserting a new one.
    let slot = registry
        .slots
        .get_mut(&target)
        .ok_or(DeliverError::NoPendingCall)?;

    // Only the awaited server may answer this call.
    if slot.waiting_on != Some(responder) {
        return Err(DeliverError::NotResponder);
    }

    match &mut slot.target {
        ReplyTarget::Sync {
            msg: slot_msg,
            waitq,
        } => {
            // A second reply from the same server must not overwrite the
            // first one (and its waiter would not be woken twice).
            if slot_msg.is_some() {
                return Err(DeliverError::NoPendingCall);
            }
            slot_msg.replace(msg);
            let wq = waitq.clone();
            drop(registry);
            if crate::trace::enabled(crate::trace::category::IPC_REPLY) {
                crate::trace::record(
                    crate::trace::category::IPC_REPLY,
                    crate::trace::TraceKind::IpcReply,
                    0,
                    crate::trace::TraceTaskCtx {
                        task_id: target.as_u64(),
                        ..crate::trace::TraceTaskCtx::empty()
                    },
                    0,
                    0,
                    target.as_u64(),
                    responder.as_u64(),
                );
            }
            wq.wake_one();
            Ok(())
        }
        ReplyTarget::AsyncRing {
            ring_id,
            user_data,
            reply_buf,
        } => {
            let ring_id = *ring_id;
            let user_data = *user_data;
            let reply_buf = *reply_buf;

            registry.slots.remove(&target);
            drop(registry);

            let mut raw = [0u8; core::mem::size_of::<IpcMessage>()];
            crate::ipc::message::ipc_message_to_raw(&msg, &mut raw);

            // The responder may be a different process/address space: copy
            // into the *caller's* validated mapping, never the current one.
            let copied = write_user_for_task(target, reply_buf, &raw);
            let res = if copied { 0 } else { -EFAULT };
            push_completion_for_ring_by_id(ring_id, user_data, res, 0);
            Ok(())
        }
    }
}

const EFAULT: i32 = 14;

#[cfg(target_arch = "x86_64")]
fn translate_writable_user_page(aspace: &AddressSpace, va: u64) -> Option<u64> {
    const PRESENT: u64 = 1 << 0;
    const WRITABLE: u64 = 1 << 1;
    const USER: u64 = 1 << 2;
    const HUGE: u64 = 1 << 7;
    const ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

    // Reject non-canonical virtual addresses: the 4-level walk below only
    // consumes bits 12..47 and would otherwise alias a different address.
    if ((va as i64) << 16) >> 16 != va as i64 {
        return None;
    }
    let page_va = va & !0xFFF;
    let mut table_phys = aspace.cr3().as_u64();
    let indices = [
        (page_va >> 39) & 0x1FF,
        (page_va >> 30) & 0x1FF,
        (page_va >> 21) & 0x1FF,
        (page_va >> 12) & 0x1FF,
    ];
    for (level, idx) in indices.iter().enumerate() {
        let entry_ptr =
            crate::memory::phys_to_virt(table_phys) as *const u64;
        let entry = unsafe { core::ptr::read_volatile(entry_ptr.add(*idx as usize)) };
        if entry & (PRESENT | WRITABLE | USER) != (PRESENT | WRITABLE | USER) {
            return None;
        }
        if level == 3 {
            if entry & HUGE != 0 {
                return None;
            }
            return Some((entry & ADDR_MASK) | (page_va & 0xFFF));
        }
        if level >= 1 && entry & HUGE != 0 {
            let offset_mask = if level == 1 {
                (1u64 << 30) - 1
            } else {
                (1u64 << 21) - 1
            };
            return Some((entry & ADDR_MASK) | (page_va & offset_mask));
        }
        table_phys = entry & ADDR_MASK;
    }
    None
}

#[cfg(not(target_arch = "x86_64"))]
fn translate_writable_user_page(aspace: &AddressSpace, va: u64) -> Option<u64> {
    use crate::arch::xshim::{PageTableFlags, VirtAddr};
    let required = PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE | PageTableFlags::WRITABLE;
    let (_, flags) = aspace.translate_to_handle(VirtAddr::new(va))?;
    if !flags.contains(required) {
        return None;
    }
    aspace.translate(VirtAddr::new(va)).map(|p| p.as_u64())
}

/// Copy `src` into the target task's user mapping after validating every
/// touched page is mapped present+writable+user. The caller must not hold any
/// IPC lock; `USER_COPY_LOCK` is taken to keep the mapping stable.
fn write_user_for_task(task_id: TaskId, ptr: u64, src: &[u8]) -> bool {
    if ptr == 0 || src.is_empty() {
        return false;
    }
    let Some(end) = ptr.checked_add(src.len() as u64) else {
        return false;
    };
    if end > crate::memory::userslice::USER_SPACE_END {
        return false;
    }
    let Some(task) = crate::process::get_task_by_id(task_id) else {
        return false;
    };
    let aspace = task.process.address_space_arc();
    let _lock = crate::memory::userslice::user_copy_lock().lock();

    let first = ptr & !0xFFF;
    let last = (end - 1) & !0xFFF;
    let mut page = first;
    loop {
        if translate_writable_user_page(&aspace, page).is_none() {
            return false;
        }
        if page == last {
            break;
        }
        page += 4096;
    }

    let mut offset = 0usize;
    while offset < src.len() {
        let va = ptr + offset as u64;
        let page_va = va & !0xFFF;
        let page_off = (va & 0xFFF) as usize;
        let chunk = (4096 - page_off).min(src.len() - offset);
        let Some(phys) = translate_writable_user_page(&aspace, page_va) else {
            return false;
        };
        let dst = crate::memory::phys_to_virt(phys + page_off as u64) as *mut u8;
        // SAFETY: the page was validated writable/user above under
        // USER_COPY_LOCK, and `chunk` stays inside this page.
        unsafe {
            core::ptr::copy_nonoverlapping(src.as_ptr().add(offset), dst, chunk);
        }
        offset += chunk;
    }
    true
}

/// Thin wrapper : resolve `ring_id` to `&Ring` and then push CQE.
fn push_completion_for_ring_by_id(ring_id: u64, user_data: u64, result: i32, flags: u32) {
    if let Some(ring) = find_ring(ring_id) {
        push_completion_for_ring(&ring, user_data, result, flags);
    }
}
