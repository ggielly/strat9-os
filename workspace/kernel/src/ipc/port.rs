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

//! IPC Port : a kernel-managed message queue with blocking send/recv.
//!
//! Each port has a bounded FIFO queue of `IpcMessage`s. Senders block if
//! the queue is full; receivers block if it's empty. The scheduler's
//! block/wake API (via `WaitQueue`) provides the blocking mechanism.

use super::message::IpcMessage;
use crate::{
    process::TaskId,
    sync::{SpinLock, WaitQueue},
};
use alloc::{collections::BTreeMap, sync::Arc};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use crossbeam_queue::ArrayQueue;

/// Maximum number of messages buffered in a single port.
const PORT_QUEUE_CAPACITY: usize = 16;

/// Unique identifier for an IPC port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PortId(pub u64);

impl PortId {
    /// Get the raw u64 value.
    pub fn as_u64(self) -> u64 {
        self.0
    }

    /// Create a PortId from a raw u64.
    pub fn from_u64(raw: u64) -> Self {
        PortId(raw)
    }
}

impl core::fmt::Display for PortId {
    /// Performs the fmt operation.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum IpcError {
    #[error("port not found")]
    PortNotFound,
    #[error("not owner of port")]
    NotOwner,
    #[error("port destroyed")]
    PortDestroyed,
    #[error("port queue full")]
    WouldBlock,
    #[error("operation timed out")]
    TimedOut,
    #[error("interrupted by signal")]
    Interrupted,
}

/// An IPC port: a bounded message queue with blocking semantics.
pub struct Port {
    /// Unique port identifier.
    pub id: PortId,
    /// TaskId of the port's creator/owner.
    pub owner: TaskId,
    /// The message queue (bounded to `PORT_QUEUE_CAPACITY`).
    queue: ArrayQueue<IpcMessage>,
    /// Set to true when the port is destroyed; blocked tasks wake with error.
    destroyed: AtomicBool,
    /// Tasks blocked because the queue is full (waiting to send).
    send_waitq: WaitQueue,
    /// Tasks blocked because the queue is empty (waiting to receive).
    recv_waitq: WaitQueue,
    /// Tasks polling the port through `SYS_HANDLE_WAIT(_MANY)`.
    poll_waitq: WaitQueue,
}

impl Port {
    /// Create a new port owned by the given task.
    fn new(id: PortId, owner: TaskId) -> Self {
        Port {
            id,
            owner,
            queue: ArrayQueue::new(PORT_QUEUE_CAPACITY),
            destroyed: AtomicBool::new(false),
            send_waitq: WaitQueue::new(),
            recv_waitq: WaitQueue::new(),
            poll_waitq: WaitQueue::new(),
        }
    }

    /// Send a message to this port.
    ///
    /// If the queue is full, the calling task blocks until space is available.
    /// Returns `Err(IpcError::PortDestroyed)` if the port is destroyed while
    /// the sender is blocked.
    pub fn send(&self, msg: IpcMessage) -> Result<(), IpcError> {
        self.send_deadline(msg, None)
    }

    /// Send a message, giving up at `deadline_ns` on the scheduler clock.
    ///
    /// `None` waits forever. On expiry the caller is removed from the wait
    /// queue (the deadline mechanism wakes it, then `wait_until_deadline`
    /// unregisters it) and [`IpcError::TimedOut`] is returned, so a missing
    /// receiver cannot block a sender forever.
    pub fn send_deadline(&self, msg: IpcMessage, deadline_ns: Option<u64>) -> Result<(), IpcError> {
        let result = self.send_waitq.wait_until_deadline(deadline_ns, || {
            // P2 fix: check for pending signals to avoid livelock.
            if crate::process::signal::has_pending_signals() {
                return Some(Err(IpcError::Interrupted));
            }
            if self.destroyed.load(Ordering::Acquire) {
                return Some(Err(IpcError::PortDestroyed));
            }
            match self.queue.push(msg) {
                Ok(()) => Some(Ok(())),
                Err(_) => None,
            }
        });
        let result = result.unwrap_or(Err(IpcError::TimedOut));
        if result.is_ok() {
            self.recv_waitq.wake_one();
            self.poll_waitq.wake_all();
        }
        result
    }

    /// Receive a message from this port.
    ///
    /// If the queue is empty, the calling task blocks until a message arrives.
    /// Returns `Err(IpcError::PortDestroyed)` if the port is destroyed while
    /// the receiver is blocked.
    pub fn recv(&self) -> Result<IpcMessage, IpcError> {
        self.recv_deadline(None)
    }

    /// Receive a message, giving up at `deadline_ns` on the scheduler clock.
    ///
    /// `None` waits forever. On expiry the caller is unregistered and
    /// [`IpcError::TimedOut`] is returned; a message that arrived at the
    /// same instant is still preferred (the condition is re-checked once
    /// after the deadline).
    pub fn recv_deadline(&self, deadline_ns: Option<u64>) -> Result<IpcMessage, IpcError> {
        let result = self.recv_waitq.wait_until_deadline(deadline_ns, || {
            if let Some(msg) = self.queue.pop() {
                return Some(Ok(msg));
            }
            // P2 fix: check for pending signals to avoid livelock.
            if crate::process::signal::has_pending_signals() {
                return Some(Err(IpcError::Interrupted));
            }
            if self.destroyed.load(Ordering::Acquire) {
                return Some(Err(IpcError::PortDestroyed));
            }
            None
        });
        let result = result.unwrap_or(Err(IpcError::TimedOut));
        if result.is_ok() {
            self.send_waitq.wake_one();
            self.poll_waitq.wake_all();
        }
        result
    }

    /// Try to send a message to this port without blocking.
    ///
    /// Returns `Ok(())` if the message was queued,
    /// or `Err(WouldBlock)` if the queue is full.
    pub fn try_send(&self, msg: IpcMessage) -> Result<(), IpcError> {
        if self.destroyed.load(Ordering::Acquire) {
            return Err(IpcError::PortDestroyed);
        }
        match self.queue.push(msg) {
            Ok(()) => {
                self.recv_waitq.wake_one();
                self.poll_waitq.wake_all();
                Ok(())
            }
            Err(_) => Err(IpcError::WouldBlock),
        }
    }

    /// Try to receive a message from this port without blocking.
    ///
    /// Returns `Ok(Some(msg))` if a message was available, `Ok(None)` if empty,
    /// or `Err(IpcError::PortDestroyed)` if the port is destroyed.
    pub fn try_recv(&self) -> Result<Option<IpcMessage>, IpcError> {
        if let Some(msg) = self.queue.pop() {
            self.send_waitq.wake_one();
            self.poll_waitq.wake_all();
            return Ok(Some(msg));
        }
        if self.destroyed.load(Ordering::Acquire) {
            return Err(IpcError::PortDestroyed);
        }
        Ok(None)
    }

    /// Mark the port as destroyed and wake all blocked tasks.
    fn destroy(&self) {
        self.destroyed.store(true, Ordering::Release);
        self.send_waitq.wake_all();
        self.recv_waitq.wake_all();
        self.poll_waitq.wake_all();
    }

    /// Wait queue woken when the port's readiness state changes.
    pub fn poll_waitq(&self) -> &WaitQueue {
        &self.poll_waitq
    }

    /// Returns whether messages is available.
    pub fn has_messages(&self) -> bool {
        !self.queue.is_empty()
    }

    /// Returns whether this can send.
    pub fn can_send(&self) -> bool {
        !self.destroyed.load(Ordering::Acquire) && !self.queue.is_full()
    }

    /// Returns whether destroyed.
    pub fn is_destroyed(&self) -> bool {
        self.destroyed.load(Ordering::Acquire)
    }
}

// ===========================================================================
// Global port registry
// ===========================================================================

/// Next port ID to assign.
static NEXT_PORT_ID: AtomicU64 = AtomicU64::new(1);

/// Global registry of all live ports.
static PORTS: SpinLock<Option<BTreeMap<PortId, Arc<Port>>>> = SpinLock::new(None);

/// Ensure the registry is initialized (called lazily).
fn ensure_registry(guard: &mut Option<BTreeMap<PortId, Arc<Port>>>) {
    if guard.is_none() {
        *guard = Some(BTreeMap::new());
    }
}

/// Create a new port owned by `owner`. Returns the new port's ID.
pub fn create_port(owner: TaskId) -> PortId {
    let id = PortId(NEXT_PORT_ID.fetch_add(1, Ordering::Relaxed));
    let port = Arc::new(Port::new(id, owner));

    let mut registry = PORTS.lock();
    ensure_registry(&mut *registry);
    registry.as_mut().unwrap().insert(id, port);

    log::debug!("IPC: created port {} (owner={})", id, owner);
    id
}

/// Look up a port by ID. Returns a cloned `Arc<Port>` if found.
pub fn get_port(id: PortId) -> Option<Arc<Port>> {
    let registry = PORTS.lock();
    registry.as_ref().and_then(|map| map.get(&id).cloned())
}

/// Destroy a port, removing it from the registry and waking all waiters.
///
/// Returns `Ok(())` if destroyed, `Err` if not found or not owned by caller.
pub fn destroy_port(id: PortId, caller: TaskId) -> Result<(), IpcError> {
    let port = {
        let mut registry = PORTS.lock();
        let map = registry.as_mut().ok_or(IpcError::PortNotFound)?;
        let port = map.get(&id).ok_or(IpcError::PortNotFound)?;
        if port.owner != caller {
            return Err(IpcError::NotOwner);
        }
        let port = port.clone();
        map.remove(&id);
        port
    };

    port.destroy();
    // Calls still queued on the port can no longer be received or replied
    // to: fail them with EPIPE instead of leaving their callers blocked.
    fail_queued_calls(&port);
    log::debug!("IPC: destroyed port {} (by task {})", id, caller);
    Ok(())
}

/// Deliver an EPIPE reply for every queued call message, so callers waiting
/// on a destroyed port are released. Plain sends have no pending slot and are
/// simply discarded.
fn fail_queued_calls(port: &Port) {
    while let Some(msg) = port.queue.pop() {
        let sender = TaskId::from_u64(msg.sender);
        if sender == port.owner {
            continue;
        }
        let mut err_reply = IpcMessage::new(0x80);
        let epipe: u32 = 32;
        err_reply.payload[0..4].copy_from_slice(&epipe.to_le_bytes());
        // The port owner is the awaited responder.
        let _ = super::reply::deliver_reply(port.owner, sender, err_reply);
    }
}

/// Clean up all ports owned by a dying task.
///
/// For each port: drain queued messages and deliver error replies to any
/// callers blocked in `wait_for_reply`, then destroy the port.
///
/// NOTE: Only covers messages still in the queue. If the owner already
/// recv'd a message but died before calling reply(), the caller task
/// remains stuck. Servers should handle their own graceful shutdown.
pub fn cleanup_ports_for_task(owner: TaskId) {
    // Two directions: calls whose server is dying (wake the callers with an
    // error) and calls made *by* the dying task (remove their slots).
    super::reply::cancel_replies_waiting_on(owner);
    super::reply::cancel_replies_of(owner);

    let owned: alloc::vec::Vec<Arc<Port>> = {
        let mut registry = PORTS.lock();
        let Some(map) = registry.as_mut() else { return };
        let ids: alloc::vec::Vec<PortId> = map
            .iter()
            .filter(|(_, p)| p.owner == owner)
            .map(|(id, _)| *id)
            .collect();
        let mut ports = alloc::vec::Vec::with_capacity(ids.len());
        for id in ids {
            if let Some(p) = map.remove(&id) {
                ports.push(p);
            }
        }
        ports
    };

    for port in owned {
        port.destroy();
        fail_queued_calls(&port);
    }
}
