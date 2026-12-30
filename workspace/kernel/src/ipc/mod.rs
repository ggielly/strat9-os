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

//! Inter-Process Communication (IPC) subsystem.
//!
//! See also: [IPC Mechanisms Guide](https://strat9-os.org/strat9-os-docs/ipc-mechanisms.html)
//! for architecture diagrams and usage patterns.
//!
//! Strat9-OS uses two complementary IPC mechanisms:
//!
//! ## 1. IPC Ports (synchronous message-passing, service endpoints)
//!
//! Each port has a bounded FIFO queue of 64-byte [`IpcMessage`]s.
//! Senders block when the queue is full; receivers block when empty.
//! Ports are owned by a single task and accessed via syscalls:
//! - `SYS_IPC_CREATE_PORT` (200) : create a new port
//! - `SYS_IPC_SEND` (201) : send a message to a port
//! - `SYS_IPC_RECV` (202) : receive a message from a port
//! - `SYS_IPC_CALL` (203) : send and wait for reply
//! - `SYS_IPC_REPLY` (204) : reply to an IPC call
//! - `SYS_IPC_BIND_PORT` (205) : bind a port to the namespace
//! - `SYS_IPC_UNBIND_PORT` (206) : unbind a port
//!
//! ## 2. Typed MPMC sync-channels (IPC-02)
//!
//! [`channel::channel`]`<T>(capacity)` creates a typed
//! Multi-Producer/Multi-Consumer channel for kernel-internal use.
//! [`channel::SyncChan`] provides a symmetric [`IpcMessage`] channel
//! exposed to userspace silos via:
//! - `SYS_CHAN_CREATE` (220) : create a channel
//! - `SYS_CHAN_SEND`   (221) : send (blocking)
//! - `SYS_CHAN_RECV`   (222) : receive (blocking)
//! - `SYS_CHAN_TRY_RECV` (223) : receive (non-blocking)
//! - `SYS_CHAN_CLOSE`  (224) : destroy the channel
//!
//! ## 3. Transport layer (N1/N2/N3)
//!
//! The [`transport`] module provides a unified trait-based IPC transport
//! layer with three levels of isolation (TypeSafe, LockFree, MMU).
//! [`lockfree_ring`] implements the N2 SPSC ring buffer.
//! [`mailbox`] implements the N1 intrusive mailbox.

pub mod channel;
pub mod cred;
pub mod lifecycle;
pub mod lockfree_ring;
pub mod mailbox;
pub mod message;
pub mod n1;
pub mod n3;
pub mod port;
pub mod quota;
pub mod reply;
pub mod semaphore;
pub mod semset;
pub mod shared_ring;
pub mod test;
pub mod transport;
pub mod v2;

pub use channel::{
    channel, create_channel, destroy_channel, get_channel, ChanId, ChannelError, Receiver, Sender,
    SyncChan,
};
pub use lifecycle::{MultiHandleDestroyError, MultiHandleResource};
pub use lockfree_ring::LockFreeRing;
pub use mailbox::IntrusiveMailbox;
pub use message::IpcMessage;
pub use n3::{
    allocate_pcid, pcid_available, MigrationFrame, MigrationState, N3MinimalContext, N3Tier,
    N3Transport, N3_SHARED_FRAME_VA,
};
pub use port::{create_port, destroy_port, get_port, IpcError, Port, PortId};
pub use quota::{IpcQuota, QuotaExceeded};
pub use semaphore::{
    create_semaphore, destroy_semaphore, get_semaphore, PosixSemaphore, SemId, SemaphoreError,
};
pub use shared_ring::{create_ring, destroy_ring, get_ring, RingError, RingId, SharedRing};
pub use transport::{
    IpcConsumer, IpcNotification, IpcProducer, IpcTransport, TransportCapabilities,
    TransportConfig, TransportCreateResult, TransportEndpoint, TransportId, TransportLevel,
    TransportManager,
};
