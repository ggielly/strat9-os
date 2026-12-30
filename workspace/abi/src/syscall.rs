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

//! Syscall number definitions for Strat9 OS.
//!
//! Each syscall is identified by a unique `usize` constant. Syscalls are
//! invoked via the `syscall` instruction on x86_64. Arguments are passed in
//! registers (RDI, RSI, RDX, R8, R9, R10); the return value is in RAX.
//!
//! **ABI convention**: Success returns a non-negative value. Errors return a
//! negative errno value (two's complement). Userspace checks
//! `if result > 0xFFFF_F000 { errno = !result + 1; }`.

// ── Block 0-99: Capability / Handle Management ──────────────────────────────

/// No-op syscall. Used for benchmarking syscall overhead.
pub const SYS_NULL: usize = 0;

/// Duplicate a capability handle.
///
/// Returns a new handle pointing to the same underlying resource.
/// The new handle has its own lifetime and must be closed independently.
pub const SYS_HANDLE_DUPLICATE: usize = 1;

/// Close a capability handle.
///
/// After this call, the handle is invalid. If this was the last reference
/// to the underlying resource, the resource is destroyed.
pub const SYS_HANDLE_CLOSE: usize = 2;

/// Wait on a capability handle until it becomes ready or the timeout expires.
///
/// - `handle`: capability handle to wait on
/// - `timeout_ns`: maximum wait time in nanoseconds (0 = infinite)
///
/// Returns `0` on success, `-ETIMEDOUT` if the timeout expired.
pub const SYS_HANDLE_WAIT: usize = 3;

/// Grant a capability handle to another process.
///
/// - `handle`: capability to grant
/// - `target_pid`: PID of the target process
///
/// The target process receives a new handle to the same resource.
/// Returns `0` on success, `-EPERM` if the caller lacks grant permission.
pub const SYS_HANDLE_GRANT: usize = 4;

/// Revoke a capability handle.
///
/// All holders of this handle (including the caller and any granted
/// recipients) lose access. The underlying resource may be destroyed
/// if no other references exist.
pub const SYS_HANDLE_REVOKE: usize = 5;

/// Grant a handle through an IPC endpoint instead of a PID.
///
/// - `handle`: capability to grant (must carry the `grant` right)
/// - `endpoint`: IPC port capability whose owner receives the handle
/// - `rights`: `CAP_RIGHT_*` mask; the granted handle never gets more rights
///   than the source handle. Unknown bits are rejected.
///
/// The target is the owner of the port, never a caller-supplied PID, so the
/// grant cannot be redirected to an unrelated or reused process. Returns the
/// new handle id as seen by the receiver.
pub const SYS_HANDLE_GRANT_TO: usize = 212;

/// `SYS_HANDLE_GRANT_TO` rights mask: read.
pub const CAP_RIGHT_READ: u32 = 1 << 0;
/// `SYS_HANDLE_GRANT_TO` rights mask: write.
pub const CAP_RIGHT_WRITE: u32 = 1 << 1;
/// `SYS_HANDLE_GRANT_TO` rights mask: execute.
pub const CAP_RIGHT_EXECUTE: u32 = 1 << 2;
/// `SYS_HANDLE_GRANT_TO` rights mask: re-grant.
pub const CAP_RIGHT_GRANT: u32 = 1 << 3;
/// `SYS_HANDLE_GRANT_TO` rights mask: revoke.
pub const CAP_RIGHT_REVOKE: u32 = 1 << 4;
/// Every right accepted by `SYS_HANDLE_GRANT_TO`.
pub const CAP_RIGHT_ALL: u32 =
    CAP_RIGHT_READ | CAP_RIGHT_WRITE | CAP_RIGHT_EXECUTE | CAP_RIGHT_GRANT | CAP_RIGHT_REVOKE;

/// Query information about a capability handle.
///
/// - `handle`: capability to query
/// - `out_ptr`: pointer to a `HandleInfo` struct that receives the result
///
/// Returns `0` on success, `-EBADF` if the handle is invalid.
pub const SYS_HANDLE_INFO: usize = 6;

/// Wait for readiness on many handles / file descriptors at once.
///
/// - `list_ptr`: pointer to an array of `WaitSource` structs
/// - `count`: number of entries (1..=64)
/// - `timeout_ns`: maximum wait time in nanoseconds (0 = non-blocking probe,
///   `u64::MAX` = infinite)
///
/// Returns the index of the first ready entry (its `revents` field is
/// written back), or `-ETIMEDOUT` when the timeout expires.
pub const SYS_HANDLE_WAIT_MANY: usize = 7;

// ── Block 100-199: Memory Management ────────────────────────────────────────

/// Map a memory region into the process address space.
///
/// - `addr`: desired virtual address (0 = kernel chooses)
/// - `len`: length in bytes (rounded up to page boundary)
/// - `prot`: protection flags (`PROT_READ | PROT_WRITE | PROT_EXEC`)
/// - `flags`: mapping flags (`MAP_SHARED`, `MAP_PRIVATE`, `MAP_ANONYMOUS`, etc.)
/// - `fd`: file descriptor for file-backed mappings (-1 for anonymous)
/// - `offset`: offset into the file (must be page-aligned)
///
/// Returns the mapped virtual address on success, or a negative errno.
pub const SYS_MMAP: usize = 100;

/// Unmap a memory region.
///
/// - `addr`: virtual address of the mapping (must be page-aligned)
/// - `len`: length in bytes (rounded up to page boundary)
///
/// After this call, the region is no longer accessible. Any dirty pages
/// are written back if the mapping was shared.
pub const SYS_MUNMAP: usize = 101;

/// Set or query the program break (data segment end).
///
/// - `addr`: new break address (0 = query current break)
///
/// Returns the current break address. If `addr` is non-zero, the break
/// is moved to `addr` (may allocate or free pages).
pub const SYS_BRK: usize = 102;

/// Remap a memory region to a new address or size.
///
/// - `old_addr`: current virtual address
/// - `old_len`: current length in bytes
/// - `new_len`: desired new length in bytes
/// - `flags`: `MREMAP_MAYMOVE` (1) to allow relocation
/// - `new_addr`: desired new address (only with `MREMAP_MAYMOVE`)
///
/// Returns the new virtual address.
pub const SYS_MREMAP: usize = 103;

/// Change memory protection flags on a mapped region.
///
/// - `addr`: start address (must be page-aligned)
/// - `len`: length in bytes (rounded up to page boundary)
/// - `prot`: new protection flags (`PROT_READ`, `PROT_WRITE`, `PROT_EXEC`)
///
/// Returns `0` on success. Common errors: `-EACCES` (trying to make
/// a mapping executable that wasn't created with PROT_EXEC).
pub const SYS_MPROTECT: usize = 104;

/// Export a memory region as a shareable handle.
///
/// - `addr`: start address of the region
/// - `len`: length in bytes
///
/// Returns a capability handle that can be granted to another process.
/// The other process can then map it with `SYS_MEM_REGION_MAP`.
pub const SYS_MEM_REGION_EXPORT: usize = 105;

/// Map an exported memory region into the current address space.
///
/// - `region_handle`: capability handle from `SYS_MEM_REGION_EXPORT`
/// - `addr`: desired virtual address (0 = kernel chooses)
/// - `len`: length in bytes
///
/// Returns the mapped virtual address.
pub const SYS_MEM_REGION_MAP: usize = 106;

/// Query metadata about an exported memory region.
///
/// - `region_handle`: capability handle from `SYS_MEM_REGION_EXPORT`
/// - `out_ptr`: pointer to a `MemRegionInfo` struct
///
/// Returns `0` on success.
pub const SYS_MEM_REGION_INFO: usize = 107;

/// Lock a mapped range in memory (pin its backing blocks).
///
/// The pages keep their physical blocks alive until `SYS_MUNLOCK`, `munmap`,
/// or process teardown. Locks are not inherited across `fork`.
///
/// - `addr`: start address (must be page-aligned)
/// - `len`: length in bytes (rounded up to a page boundary)
///
/// Returns `0` on success. Fails with `-EINVAL` when the range is not
/// fully mapped or is outside user space.
pub const SYS_MLOCK: usize = 108;

/// Unlock a range previously passed to `SYS_MLOCK`.
///
/// Only mappings fully contained in `[addr, addr + len)` are unlocked; a
/// partially covered mapping stays pinned (the lock granularity is the
/// effective mapping, not the 4 KiB page).
///
/// Returns `0` on success.
pub const SYS_MUNLOCK: usize = 109;

// ── Block 200-219: IPC ─────────────────────────────────────────────────────

/// Create a new IPC port.
///
/// Returns a capability handle for the port. The port is owned by the
/// calling process and can receive messages from other processes that
/// hold a handle to it.
pub const SYS_IPC_CREATE_PORT: usize = 200;

/// Send a message to an IPC port.
///
/// - `port_handle`: capability handle of the target port
/// - `msg_ptr`: pointer to the message data
///
/// Blocks if the port's message queue is full.
pub const SYS_IPC_SEND: usize = 201;

/// Receive a message from an IPC port.
///
/// - `port_handle`: capability handle of the port
/// - `buf_ptr`: buffer to receive the message
///
/// Blocks until a message is available. Returns 0 on success.
pub const SYS_IPC_RECV: usize = 202;

/// Synchronous RPC: send a message and wait for a reply.
///
/// - `port_handle`: capability handle of the target port
/// - `msg_ptr`: pointer to the request message
///
/// Blocks until the server replies. Equivalent to `SYS_IPC_SEND` +
/// `SYS_IPC_RECV` with automatic reply routing.
pub const SYS_IPC_CALL: usize = 203;

/// Reply to the current IPC call.
///
/// - `msg_ptr`: pointer to the reply message
/// - `msg_len`: length of the reply
///
/// Must be called from within an `IPC_CALL` handler. Wakes the waiting caller.
pub const SYS_IPC_REPLY: usize = 204;

/// Bind a port as a listener in the IPC namespace.
///
/// - `port_handle`: capability handle of the port
///
/// After binding, other processes can connect to this port by name.
pub const SYS_IPC_BIND_PORT: usize = 205;

/// Unbind a listening port from the IPC namespace.
///
/// - `port_handle`: capability handle of the port
///
/// The port continues to exist but is no longer discoverable by name.
pub const SYS_IPC_UNBIND_PORT: usize = 206;

/// Non-blocking receive from an IPC port.
///
/// - `port_handle`: capability handle of the port
/// - `buf_ptr`: buffer to receive the message
/// - `buf_len`: size of the buffer
///
/// Returns the number of bytes received, or `0` if no message is available
/// (does not block). Returns `-EAGAIN` if the port is empty.
pub const SYS_IPC_TRY_RECV: usize = 207;

/// Connect to a bound IPC port by name.
///
/// - `port_handle`: capability handle (used for authentication/permissions)
///
/// Returns a new handle to the connected port, or `-ENOENT` if not found.
pub const SYS_IPC_CONNECT: usize = 208;

/// Non-blocking send to an IPC port.
///
/// - `port_handle`: capability handle of the target port
/// - `msg_ptr`: pointer to the message data
///
/// Returns `0` if the message was queued. Never blocks: returns `-EAGAIN` when
/// the port's message queue (16 slots) is full.
pub const SYS_IPC_TRY_SEND: usize = 209;

/// Create a shared ring buffer for zero-copy IPC.
///
/// - `size_log2`: log2 of the ring size in bytes (e.g., 12 = 4096 bytes)
///
/// Returns a capability handle for the ring. The ring can be mapped into
/// another process's address space with `SYS_IPC_RING_MAP`.
pub const SYS_IPC_RING_CREATE: usize = 210;

/// Map a shared ring buffer into the current address space.
///
/// - `ring_handle`: capability handle from `SYS_IPC_RING_CREATE`
/// - `addr`: desired virtual address (0 = kernel chooses)
///
/// Returns the mapped virtual address.
pub const SYS_IPC_RING_MAP: usize = 211;

/// Send a message with a bounded wait for queue space.
///
/// Same as [`SYS_IPC_SEND`] plus a `timeout_ns` argument. `0` waits forever.
/// Returns `-ETIMEDOUT` if the port's queue stays full past the deadline.
/// Kept as a separate number so pre-0.5 binaries that call `SYS_IPC_SEND`
/// with only two arguments cannot be misread as passing a timeout.
pub const SYS_IPC_SEND_TIMEOUT: usize = 213;

/// Receive a message with a bounded wait.
///
/// Same as [`SYS_IPC_RECV`] plus `timeout_ns` (`0` = forever). Returns
/// `-ETIMEDOUT` on expiry, distinct from `-EPIPE` (dead port).
pub const SYS_IPC_RECV_TIMEOUT: usize = 214;

/// Synchronous RPC with a single end-to-end deadline.
///
/// Same as [`SYS_IPC_CALL`] plus `timeout_ns` (`0` = forever), which covers
/// both the blocking send and the wait for the reply. On expiry the reply
/// slot is closed and a late `SYS_IPC_REPLY` fails with `-EPIPE`.
pub const SYS_IPC_CALL_TIMEOUT: usize = 215;

// ── Block 220-224: Typed Channels (MPMC) ───────────────────────────────────

/// Create a typed MPMC channel.
///
/// - `capacity`: maximum number of messages the channel can hold
///
/// Returns a capability handle for the channel. Both endpoints (sender
/// and receiver) share the same handle; the channel is symmetric.
pub const SYS_CHAN_CREATE: usize = 220;

/// Send a message through a typed channel (blocks if full).
///
/// - `handle`: channel handle
/// - `msg_ptr`: pointer to the message data
///
/// Blocks until space is available in the channel buffer.
pub const SYS_CHAN_SEND: usize = 221;

/// Receive a message from a typed channel (blocks if empty).
///
/// - `handle`: channel handle
/// - `msg_ptr`: buffer to receive the message
///
/// Blocks until a message is available.
pub const SYS_CHAN_RECV: usize = 222;

/// Non-blocking receive from a typed channel.
///
/// - `handle`: channel handle
/// - `msg_ptr`: buffer to receive the message
///
/// Returns `1` if a message was received, `0` if the channel is empty.
pub const SYS_CHAN_TRY_RECV: usize = 223;

/// Close a typed channel handle.
///
/// - `handle`: channel handle
///
/// If this was the last handle, the channel is destroyed and all
/// pending senders/receivers receive `EPIPE`.
pub const SYS_CHAN_CLOSE: usize = 224;

/// Send into a typed channel with a bounded wait for space.
///
/// Same as [`SYS_CHAN_SEND`] plus `timeout_ns` (`0` = forever).
pub const SYS_CHAN_SEND_TIMEOUT: usize = 225;

/// Receive from a typed channel with a bounded wait.
///
/// Same as [`SYS_CHAN_RECV`] plus `timeout_ns` (`0` = forever).
pub const SYS_CHAN_RECV_TIMEOUT: usize = 226;

// ── Block 230-234: Semaphores ───────────────────────────────────────────────

/// Create a POSIX counting semaphore.
///
/// - `initial_value`: initial count of the semaphore
///
/// Returns a capability handle for the semaphore.
pub const SYS_SEM_CREATE: usize = 230;

/// Decrement (wait on) a semaphore. Blocks if the count is zero.
///
/// - `handle`: semaphore handle
pub const SYS_SEM_WAIT: usize = 231;

/// Non-blocking decrement (trywait) on a semaphore.
///
/// - `handle`: semaphore handle
///
/// Returns `1` if the semaphore was decremented, `0` if it would block.
pub const SYS_SEM_TRYWAIT: usize = 232;

/// Increment (post) a semaphore, waking a waiter if any.
///
/// - `handle`: semaphore handle
pub const SYS_SEM_POST: usize = 233;

/// Wait on a semaphore with a bounded wait.
///
/// Same as [`SYS_SEM_WAIT`] plus `timeout_ns` (`0` = forever). Returns
/// `-ETIMEDOUT` if the count is still zero at expiry.
pub const SYS_SEM_WAIT_TIMEOUT: usize = 235;

/// Close a semaphore handle.
///
/// - `handle`: semaphore handle
pub const SYS_SEM_CLOSE: usize = 234;

// ── Block 240-249: PCI ──────────────────────────────────────────────────────

/// Enumerate PCI devices matching specified criteria.
///
/// - `criteria_ptr`: pointer to a `PciProbeCriteria` struct (class, subclass, vendor/device ID)
/// - `out_ptr`: buffer to receive `PciDevice` structs
/// - `max_count`: maximum number of devices to return
///
/// Returns the number of matching devices found.
pub const SYS_PCI_ENUM: usize = 240;

/// Read a PCI configuration space register.
///
/// - `addr_ptr`: pointer to a `PciAddress` struct (bus/device/function)
/// - `offset`: register offset within config space
/// - `width`: access width in bytes (1, 2, or 4)
///
/// Returns the register value.
pub const SYS_PCI_CFG_READ: usize = 241;

/// Write a PCI configuration space register.
///
/// - `addr_ptr`: pointer to a `PciAddress` struct
/// - `offset`: register offset within config space
/// - `width`: access width in bytes (1, 2, or 4)
/// - `value`: value to write
pub const SYS_PCI_CFG_WRITE: usize = 242;

/// Re-enumerate the PCI bus.
///
/// Invalidates the boot-time snapshot and walks ECAM/I/O config space again.
/// Used by the device manager when a hotplug event is received.
///
/// Returns the number of devices found.
pub const SYS_PCI_RESCAN: usize = 243;

// ── Block 250-254: Async I/O ────────────────────────────────────────────────

/// Set up async event notification on a file descriptor.
///
/// - `handle`: file descriptor to monitor
/// - `event_mask`: bitmask of events to watch (`POLLIN`, `POLLOUT`, etc.)
///
/// Returns an async context handle for use with `SYS_ASYNC_ENTER`.
pub const SYS_ASYNC_SETUP: usize = 250;

/// Enter async wait on a previously set up context.
///
/// - `ctx`: async context handle from `SYS_ASYNC_SETUP`
///
/// Yields the current thread until one of the monitored events fires.
/// The event type is returned in RAX.
pub const SYS_ASYNC_ENTER: usize = 251;

/// Cancel a pending async wait.
///
/// - `ctx`: async context handle
///
/// Wakes the thread immediately with `-ECANCELED` as the result.
pub const SYS_ASYNC_CANCEL: usize = 252;

/// Map a shared ring buffer to an async context for event delivery.
///
/// - `ctx`: async context handle
/// - `ring_handle`: capability handle of a shared ring buffer
///
/// Events are delivered as messages in the ring buffer instead of
/// waking the thread directly.
pub const SYS_ASYNC_MAP: usize = 253;

/// Destroy an async context and release its resources.
///
/// - `ctx`: async context handle
pub const SYS_ASYNC_DESTROY: usize = 254;

// ── Block 260-269: IPC Transport Layer ──────────────────────────────────────

/// Create an IPC transport between two silos.
///
/// - `dst_silo`: destination silo ID
/// - `config_flags`: transport configuration (level, ring capacity, etc.)
///
/// Returns a transport capability handle. The transport level is selected
/// automatically based on the silo tiers (TypeSafe / LockFree / MMU).
pub const SYS_TRANSPORT_CREATE: usize = 260;

/// Send a message through an IPC transport.
///
/// - `transport_handle`: transport capability from `SYS_TRANSPORT_CREATE`
/// - `buf_ptr`: pointer to the message data
/// - `buf_len`: length of the message
///
/// Dispatches to the appropriate transport (N1/N2/N3) automatically.
pub const SYS_TRANSPORT_SEND: usize = 261;

/// Receive a message from an IPC transport.
///
/// - `transport_handle`: transport capability
/// - `buf_ptr`: buffer to receive the message
/// - `buf_len`: size of the buffer
///
/// Returns the number of bytes received.
pub const SYS_TRANSPORT_RECV: usize = 262;

/// Close an IPC transport and release its resources.
///
/// - `transport_handle`: transport capability
///
/// All pending messages are discarded. Both endpoints are invalidated.
pub const SYS_TRANSPORT_CLOSE: usize = 263;

/// Query information about an IPC transport.
///
/// - `transport_handle`: transport capability
/// - `out_ptr`: pointer to a `TransportInfo` struct
///
/// Returns the transport level, capacity, and performance statistics.
pub const SYS_TRANSPORT_INFO: usize = 264;

// ── Block 270-289: IPC v2 ───────────────────────────────────────────────────
//
// Authority comes from handles (§1); each syscall takes at most six arguments.
// See `docs-site/src/ipc-abi-v2.md` §13.

/// Create an endpoint. Args: `queue_depth, flags`. Returns a RECV handle.
pub const SYS_EP_CREATE: usize = 270;

/// Mint a badged handle. Args: `handle, badge, rights`. Returns a new handle.
pub const SYS_IPC_MINT: usize = 271;

/// Send a message. Args: `send_h, *MsgBuf, flags, timeout_ns`. Returns `0`.
pub const SYS_EP_SEND: usize = 272;

/// Synchronous call. Args: `send_h, *MsgBuf req, *MsgBuf resp, flags,
/// timeout_ns`. Returns `0`.
pub const SYS_EP_CALL: usize = 273;

/// Receive a message. Args: `recv_h, *MsgBuf, flags, timeout_ns`. Returns `kind`.
pub const SYS_EP_RECV: usize = 274;

/// Reply to a call. Args: `reply_h, *MsgBuf`. Returns `0`.
pub const SYS_EP_REPLY: usize = 275;

/// Reply then receive. Args: `reply_h, *MsgBuf reply, recv_h, *MsgBuf recv,
/// flags, timeout_ns`. Returns `kind`.
pub const SYS_EP_REPLY_RECV: usize = 276;

/// Bind a notification to an endpoint. Args: `recv_h, notif_h`. Returns `0`.
pub const SYS_EP_BIND_NOTIF: usize = 277;

/// Create a notification. Args: `flags`. Returns a handle with
/// `NOTIF_SIGNAL | NOTIF_WAIT | NOTIF_MINT`.
pub const SYS_NOTIF_CREATE: usize = 278;

/// Signal a notification. Args: `notif_h, bits`. Returns `0`.
pub const SYS_NOTIF_SIGNAL: usize = 279;

/// Wait on a notification. Args: `notif_h, *u64 out_bits, flags,
/// timeout_ns`. Returns `0`.
pub const SYS_NOTIF_WAIT: usize = 280;

/// Bind an endpoint in the namespace. Args: `ep_h, path_ptr, path_len,
/// flags`. Returns `0`.
pub const SYS_NS_BIND: usize = 281;

/// Look up a namespace path. Args: `path_ptr, path_len, rights`. Returns a
/// SEND handle.
pub const SYS_NS_LOOKUP: usize = 282;

/// Unbind a namespace path. Args: `path_ptr, path_len`. Returns `0`.
pub const SYS_NS_UNBIND: usize = 283;

/// Create a memory object. Args: `size, flags`. Returns a handle.
pub const SYS_MEMOBJ_CREATE: usize = 284;

/// Map a memory object. Args: `mem_h, addr_hint, offset, len, prot`.
/// Returns the mapped address.
pub const SYS_MEMOBJ_MAP: usize = 285;

/// Reserved IPC v2 syscalls 286-289; the kernel returns `ENOSYS`.
pub const SYS_IPC_V2_RESERVED: [usize; 4] = [286, 287, 288, 289];

// ── Block 300-399: Process / Thread Management ──────────────────────────────

/// Terminate the current process with an exit code.
///
/// - `exit_code`: process exit status
///
/// This syscall never returns. All threads in the process are terminated.
pub const SYS_PROC_EXIT: usize = 300;

/// Yield the CPU to the scheduler.
///
/// The current thread is placed at the back of the run queue and another
/// thread is scheduled. Returns `0` when the thread is rescheduled.
pub const SYS_PROC_YIELD: usize = 301;

/// Fork the current process (copy-on-write).
///
/// - `frame`: pointer to the `SyscallFrame` to restore in the child
///
/// Returns `0` in the child process, and the child PID in the parent.
/// The child gets a copy of the parent's address space (COW).
pub const SYS_PROC_FORK: usize = 302;

/// Sleep on a futex word. Blocks if `*addr == val`.
///
/// - `addr`: futex word address
/// - `val`: expected value
/// - `timeout_ns`: timeout in nanoseconds (0 = infinite)
///
/// Returns `0` on wakeup, `-EAGAIN` if value mismatch, `-ETIMEDOUT` on timeout.
pub const SYS_FUTEX_WAIT: usize = 303;

/// Wake up to N waiters blocked on a futex word.
///
/// - `addr`: futex word address
/// - `max_wake`: maximum number of waiters to wake
///
/// Returns the number of waiters actually woken.
pub const SYS_FUTEX_WAKE: usize = 304;

/// Wake waiters on `addr` and requeue remaining waiters to `addr2`.
///
/// - `addr`: source futex word
/// - `max_wake`: maximum waiters to wake
/// - `addr2`: destination futex word for requeue
/// - `max_requeue`: maximum waiters to requeue
///
/// Returns the number of waiters woken.
pub const SYS_FUTEX_REQUEUE: usize = 305;

/// Conditional requeue: only requeue if `*addr == cmp_val`.
///
/// - `addr`: source futex word
/// - `max_wake`: maximum waiters to wake
/// - `addr2`: destination futex word for requeue
/// - `max_requeue`: maximum waiters to requeue
/// - `cmp_val`: expected value at `addr`
///
/// Returns the number of waiters woken.
pub const SYS_FUTEX_CMP_REQUEUE: usize = 306;

/// Atomic operation on `addr2` + wake waiters on `addr`.
///
/// - `addr`: source futex word to wake from
/// - `max_wake`: maximum waiters to wake
/// - `addr2`: target futex word for atomic operation
/// - `max_requeue`: maximum waiters to requeue
/// - `wake_op`: encoded atomic operation (op, cmp_op, cmp_val, shift)
///
/// Returns the number of waiters woken.
pub const SYS_FUTEX_WAKE_OP: usize = 307;

/// Get the current process ID (PID).
///
/// Returns the PID of the calling process.
pub const SYS_PROC_GETPID: usize = 308;

/// Get the parent process ID (PPID).
///
/// Returns the PID of the parent process, or 0 if the parent has exited.
pub const SYS_PROC_GETPPID: usize = 309;

/// Wait for a specific child process to change state.
///
/// - `pid`: child PID to wait for (-1 = any child)
/// - `status_ptr`: pointer to receive exit status
/// - `options`: `WNOHANG`, `WUNTRACED`, `WCONTINUED` flags
///
/// Returns the child PID, or `-ECHILD` if no children exist.
pub const SYS_PROC_WAITPID: usize = 310;

/// Get the current process ID (alias for `SYS_PROC_GETPID`).
pub const SYS_GETPID: usize = 311;

/// Select the syscall ABI personality of the calling process.
///
/// - `abi`: `PROC_ABI_NATIVE` (0) or `PROC_ABI_LINUX` (1).
///
/// Switching to `PROC_ABI_LINUX` makes every subsequent `syscall` from this
/// process use the Linux x86_64 number space and wire formats. The switch is
/// one-way (a Linux process cannot go back to the native ABI) and refused
/// while the process is multithreaded. Returns `0` on success.
pub const SYS_PROC_SET_ABI: usize = 313;

/// Native Strat9 syscall ABI (`SYS_PROC_SET_ABI` argument).
pub const PROC_ABI_NATIVE: u64 = 0;
/// Linux x86_64 syscall ABI (`SYS_PROC_SET_ABI` argument).
pub const PROC_ABI_LINUX: u64 = 1;

/// Get the current thread ID (TID).
///
/// Returns the TID of the calling thread. TIDs are unique per-thread.
pub const SYS_GETTID: usize = 312;

/// Get the parent process ID (alias for `SYS_PROC_GETPPID`).
pub const SYS_GETPPID: usize = SYS_PROC_GETPPID;

/// Wait for any child process to change state.
///
/// Returns the PID of the terminated child, or `-ECHILD` if no children.
pub const SYS_PROC_WAIT: usize = 314;

/// Execute a new program, replacing the current process image.
///
/// - `path_ptr`: pointer to the null-terminated path string
/// - `path_len`: length of the path string
/// - `argv_ptr`: pointer to the argument array
/// - `envp_ptr`: pointer to the environment array
///
/// This syscall never returns on success. The current process image is
/// replaced with the new ELF binary.
pub const SYS_PROC_EXECVE: usize = 315;

/// File control operations (fcntl).
///
/// - `fd`: file descriptor
/// - `cmd`: command (`F_DUPFD`, `F_GETFD`, `F_SETFD`, `F_GETFL`, `F_SETFL`)
/// - `arg`: command-specific argument
///
/// Returns a command-dependent value.
pub const SYS_FCNTL: usize = 316;

/// Set the process group ID of a process.
///
/// - `pid`: target process ID (0 = current process)
/// - `pgid`: desired process group ID
pub const SYS_SETPGID: usize = 317;

/// Get the process group ID of a process.
///
/// - `pid`: target process ID (0 = current process)
///
/// Returns the process group ID.
pub const SYS_GETPGID: usize = 318;

/// Create a new session and set the process group ID.
///
/// Returns the new session ID. The calling process becomes the session
/// leader with a new process group.
pub const SYS_SETSID: usize = 319;

// ── Block 320-353: Signal Handling ──────────────────────────────────────────

/// Send a signal to a process.
///
/// - `pid`: target process ID (negative = send to process group)
/// - `signum`: signal number (1-31)
///
/// Returns `0` on success, `-ESRCH` if process not found.
pub const SYS_KILL: usize = 320;

/// Get or set the signal mask of the current thread.
///
/// - `how`: `SIG_BLOCK` (0), `SIG_UNBLOCK` (1), or `SIG_SETMASK` (2)
/// - `set_ptr`: pointer to signal set to apply
/// - `oldset_ptr`: pointer to receive the previous signal set (0 = ignore)
pub const SYS_SIGPROCMASK: usize = 321;

/// Set the action for a signal.
///
/// - `signum`: signal number
/// - `act_ptr`: pointer to `Sigaction` struct (handler, flags, mask)
/// - `oact_ptr`: pointer to receive the previous action (0 = ignore)
pub const SYS_SIGACTION: usize = 322;

/// Set the alternate signal stack for the current thread.
///
/// - `ss_ptr`: pointer to `Stack` struct (base, size, flags)
/// - `old_ss_ptr`: pointer to receive the previous stack (0 = ignore)
pub const SYS_SIGALTSTACK: usize = 323;

/// Get the set of pending signals for the current thread.
///
/// - `set_ptr`: pointer to receive the signal set
pub const SYS_SIGPENDING: usize = 324;

/// Suspend the current thread until a signal is delivered.
///
/// - `mask_ptr`: pointer to signal set to temporarily unblock
///
/// This syscall does not return normally; it returns when a signal handler runs.
pub const SYS_SIGSUSPEND: usize = 325;

/// Suspend the current thread until a specific signal is delivered.
///
/// - `set_ptr`: pointer to signal set to wait for
/// - `info_ptr`: pointer to receive signal info
/// - `timeout_ptr`: pointer to timeout (0 = infinite)
///
/// Returns the signal number that was delivered.
pub const SYS_SIGTIMEDWAIT: usize = 326;

/// Queue a signal with associated data to a process.
///
/// - `pid`: target process ID
/// - `signum`: signal number
/// - `sigval_ptr`: pointer to `Sigval` union (integer or pointer)
///
/// Unlike `SYS_KILL`, this delivers the signal asynchronously with data.
pub const SYS_SIGQUEUE: usize = 327;

/// Send a signal to all processes in a process group.
///
/// - `pgrp`: process group ID
/// - `signum`: signal number
pub const SYS_KILLPG: usize = 328;

/// Get the current value of an interval timer.
///
/// - `which`: timer type (`ITIMER_REAL`, `ITIMER_VIRTUAL`, `ITIMER_PROF`)
/// - `out_ptr`: pointer to receive the `itimerval` struct
pub const SYS_GETITIMER: usize = 329;

/// Set an interval timer.
///
/// - `which`: timer type
/// - `in_ptr`: pointer to `itimerval` struct (interval + initial value)
/// - `out_ptr`: pointer to receive the previous value (0 = ignore)
pub const SYS_SETITIMER: usize = 330;

/// Get the current process group ID.
///
/// Returns the process group ID of the calling process.
pub const SYS_GETPGRP: usize = 331;

/// Get the session ID of a process.
///
/// - `pid`: target process ID (0 = current process)
///
/// Returns the session ID.
pub const SYS_GETSID: usize = 332;

/// Set the clear-on-exit TID address for the current thread.
///
/// - `tidptr`: pointer to the TID variable (for `CLONE_CHILD_CLEARTID`)
///
/// When the thread exits, the kernel clears the memory at `tidptr` and
/// wakes any futex waiters on that address.
pub const SYS_SET_TID_ADDRESS: usize = 333;

/// Exit all threads in the current process.
///
/// - `exit_code`: process exit status
///
/// This is the multi-threaded equivalent of `SYS_PROC_EXIT`. All threads
/// are terminated, not just the calling thread.
pub const SYS_EXIT_GROUP: usize = 334;

/// Get the real user ID of the calling process.
pub const SYS_GETUID: usize = 335;

/// Get the effective user ID of the calling process.
pub const SYS_GETEUID: usize = 336;

/// Get the real group ID of the calling process.
pub const SYS_GETGID: usize = 337;

/// Get the effective group ID of the calling process.
pub const SYS_GETEGID: usize = 338;

/// Set the real user ID of the calling process.
///
/// - `uid`: new real user ID
///
/// Requires root privileges. Also sets the effective UID.
pub const SYS_SETUID: usize = 339;

/// Set the real group ID of the calling process.
///
/// - `gid`: new real group ID
///
/// Requires root privileges. Also sets the effective GID.
pub const SYS_SETGID: usize = 340;

/// Create a new thread within the current process.
///
/// - `entry`: thread entry point address
/// - `stack`: thread stack base address
/// - `arg`: argument passed to the thread entry point
///
/// Returns the new thread ID (TID).
pub const SYS_THREAD_CREATE: usize = 341;

/// Wait for a thread to exit.
///
/// - `tid`: thread ID to wait for
/// - `status_ptr`: pointer to receive the exit status (0 = ignore)
///
/// Blocks until the thread terminates.
pub const SYS_THREAD_JOIN: usize = 342;

/// Terminate the current thread.
///
/// - `status`: thread exit status
///
/// This syscall never returns. Only the calling thread is terminated;
/// other threads in the process continue running.
pub const SYS_THREAD_EXIT: usize = 343;

/// Get system identification information.
///
/// - `uts_ptr`: pointer to a `Utsname` struct that receives:
///   - `sysname`: OS name ("Strat9")
///   - `nodename`: hostname
///   - `release`: kernel version
///   - `version`: build timestamp
///   - `machine`: architecture ("x86_64")
///
/// Returns `0` on success.
pub const SYS_UNAME: usize = 344;

// ── Block 345-349: Scheduling ──────────────────────────────────────────────
//
// Exposes the per-task scheduling policy that the kernel already applies
// internally (`SchedPolicy`: Fair/Nice, RealTime RR/FIFO, Idle). Policy
// values are integers rather than a single opaque enum so that the ranges
// (Nice -20..=19, RT 0..=99) remain visible to userspace.

/// Fair scheduling policy (CFS-like); `priority` is a Nice value.
pub const SCHED_POLICY_FAIR: u32 = 0;
/// Real-time round-robin; `priority` is an RT priority in `0..=99`.
pub const SCHED_POLICY_RR: u32 = 1;
/// Real-time FIFO; `priority` is an RT priority in `0..=99`.
pub const SCHED_POLICY_FIFO: u32 = 2;
/// Idle-only policy; `priority` is ignored.
pub const SCHED_POLICY_IDLE: u32 = 3;

/// Change the scheduling policy/priority of the calling task.
///
/// - `policy`: one of `SCHED_POLICY_{FAIR,RR,FIFO,IDLE}`
/// - `priority`: Nice value (`-20..=19`) for `FAIR`, RT priority (`0..=99`)
///   for `RR`/`FIFO`, ignored for `IDLE`. Passed as a signed 32-bit value
///   in the low half of the argument.
///
/// Returns `0` on success. Raises the calling task's eligibility
/// immediately: it is requeued in the class matching the new policy.
/// Elevating to a real-time policy requires silo-admin capability; lowering
/// to `FAIR`/`IDLE` is always allowed.
pub const SYS_SCHED_SET: usize = 345;

/// Read the scheduling policy/priority of the calling task.
///
/// Returns a packed value: low 32 bits = policy (`SCHED_POLICY_*`), bits
/// 32-39 = priority. For `FAIR` the priority is Nice offset by 20
/// (`0` = -20, `20` = 0, `39` = 19); for `RR`/`FIFO` it is the RT priority
/// (`0..=99`); `IDLE` reports 0. The sign is never encoded in bit 63.
pub const SYS_SCHED_GET: usize = 346;

/// Set the soft CPU affinity mask of the calling task.
///
/// - `mask`: bit N set = CPU N allowed. `0` removes the restriction.
///
/// Bits at or above the platform CPU count are rejected with `-EINVAL`.
/// Returns `0` on success.
pub const SYS_SCHED_SETAFFINITY: usize = 347;

/// Get the soft CPU affinity mask of the calling task.
///
/// Returns the mask (`0` means "no restriction"). The value is exactly what
/// was passed to `SYS_SCHED_SETAFFINITY`.
pub const SYS_SCHED_GETAFFINITY: usize = 348;

/// Read scheduling statistics for the calling task.
///
/// - `out_ptr`: pointer to a [`crate::data::SchedInfo`] structure.
///
/// Returns `0` on success, `-EFAULT` if `out_ptr` is not writable.
/// The structure exposes the fields used to diagnose priority inversion and
/// real-time budget overruns without kernel instrumentation.
pub const SYS_SCHED_INFO: usize = 349;

/// Architecture-specific process control.
///
/// - `code`: operation code (`ARCH_SET_FS` = 0x1001, `ARCH_GET_FS` = 0x1002)
/// - `addr`: address value (for set operations)
///
/// Used primarily to set the FS base for thread-local storage.
pub const SYS_ARCH_PRCTL: usize = 350;

/// Send a signal to a specific thread.
///
/// - `tgid`: thread group ID (process ID)
/// - `tid`: target thread ID
/// - `signum`: signal number
///
/// Unlike `SYS_KILL`, this targets a specific thread within a process.
pub const SYS_TGKILL: usize = 352;

/// Return from a signal handler.
///
/// Restores the signal mask and registers from the signal frame on the
/// user stack. This syscall is invoked implicitly by the kernel when
/// returning from a signal handler trampoline.
pub const SYS_RT_SIGRETURN: usize = 353;

// ── Block 400-499: Filesystem / VFS ─────────────────────────────────────────

/// Open a file by path.
///
/// - `path_ptr`: pointer to the null-terminated path string
/// - `path_len`: length of the path
/// - `flags`: open flags (`O_RDONLY`, `O_WRONLY`, `O_RDWR`, `O_CREAT`, etc.)
///
/// Returns a file descriptor on success.
pub const SYS_OPEN: usize = 403;

/// Write data to a file descriptor.
///
/// - `fd`: file descriptor
/// - `buf_ptr`: pointer to the data buffer
/// - `buf_len`: number of bytes to write
///
/// Returns the number of bytes actually written.
pub const SYS_WRITE: usize = 404;

/// Read data from a file descriptor.
///
/// - `fd`: file descriptor
/// - `buf_ptr`: buffer to receive the data
/// - `buf_len`: maximum number of bytes to read
///
/// Returns the number of bytes actually read (0 = end of file).
pub const SYS_READ: usize = 405;

/// Close a file descriptor.
///
/// - `fd`: file descriptor to close
///
/// After this call, the file descriptor is invalid.
pub const SYS_CLOSE: usize = 406;

/// Set the file position of a file descriptor.
///
/// - `fd`: file descriptor
/// - `offset`: new position offset
/// - `whence`: `SEEK_SET` (0), `SEEK_CUR` (1), or `SEEK_END` (2)
///
/// Returns the new file position.
pub const SYS_LSEEK: usize = 407;

/// Get file status information by file descriptor.
///
/// - `fd`: file descriptor
/// - `stat_ptr`: pointer to a `FileStat` struct to receive the result
///
/// Returns `0` on success.
pub const SYS_FSTAT: usize = 408;

/// Get file status information by path.
///
/// - `path_ptr`: pointer to the path string
/// - `path_len`: length of the path
/// - `stat_ptr`: pointer to a `FileStat` struct
///
/// Returns `0` on success.
pub const SYS_STAT: usize = 409;

// ── Block 470-489: Network ──────────────────────────────────────────────────

/// Receive a network packet.
///
/// - `buf_ptr`: buffer to receive the packet data
/// - `buf_len`: size of the buffer
///
/// Returns the number of bytes received. The packet includes all headers
/// (Ethernet, IP, TCP/UDP).
pub const SYS_NET_RECV: usize = 470;

/// Send a network packet.
///
/// - `buf_ptr`: pointer to the packet data (including all headers)
/// - `buf_len`: length of the packet
///
/// Returns the number of bytes sent.
pub const SYS_NET_SEND: usize = 471;

/// Query network interface information.
///
/// - `info_type`: information type (IP address, MAC, link status, etc.)
/// - `buf_ptr`: buffer to receive the information
///
/// Returns `0` on success.
pub const SYS_NET_INFO: usize = 472;

/// Open the default network device and obtain a `Nic` capability.
///
/// Must be called once by the networking strate before any other network
/// syscall.  The caller must belong to a `NET`, `DRV` or `SYS` silo.
///
/// Returns the capability handle (currently also usable as a device id).
pub const SYS_NET_OPEN: usize = 473;

/// Register the calling task as the strate-net networking silo.
///
/// Called once by strate-net during startup.  The NIC IRQ handler uses
/// this registration to wake the networking task when packets arrive.
///
/// Returns `0` on success.
pub const SYS_NET_REGISTER: usize = 474;

/// Map the shared RX/TX queue region of a network device.
///
/// - `dev`: handle returned by `SYS_NET_OPEN`
/// - `qid`: queue index
/// - `out_ptr`: pointer to a `NetQueueMap` result
///
/// Returns the mapped length on success.
pub const SYS_NET_QUEUE_MAP: usize = 475;

/// Ring the TX doorbell of a queue.
pub const SYS_NET_KICK: usize = 476;

/// Bind a queue interrupt to an IPC port (or event counter).
///
/// - `dev`: device handle
/// - `qid`: queue index
/// - `port`: IPC port handle that receives `NET_EVENT_RX` messages
pub const SYS_NET_IRQ_BIND: usize = 477;

/// Query link state and MTU.
pub const SYS_NET_LINK: usize = 478;

/// Receive up to `max` frames in one syscall.
pub const SYS_NET_RX_BATCH: usize = 479;

/// Transmit up to `count` frames in one syscall.
pub const SYS_NET_TX_BATCH: usize = 480;

/// Query queue features and statistics.
pub const SYS_NET_QUEUE_INFO: usize = 481;

/// Wait for a network event (blocking) or poll it (non-blocking).
pub const SYS_NET_EVENT_WAIT: usize = 482;

/// Get or set negotiated device features.
pub const SYS_NET_FEATURES: usize = 483;

/// Notify the kernel that a shared-queue TX descriptor has been published.
pub const SYS_NET_TX_PUBLISH: usize = 484;

/// Drain one device hotplug/link event into a `NetEvent`.
pub const SYS_NET_DEVICE_EVENT: usize = 485;

/// Quiesce a device (stop DMA/interrupts, drain queues).
pub const SYS_NET_QUIESCE: usize = 486;

/// Resume a quiesced device.
pub const SYS_NET_RESUME: usize = 487;

/// Unmap a shared queue region (hot-restart cleanup).
pub const SYS_NET_QUEUE_UNMAP: usize = 488;

// =============================================================================
// IOMMU / DMA domain management (520-539)
// =============================================================================
//
// P0 exposes bookkeeping only: the ABI lets a driver obtain a domain, map and
// unmap buffers, and query the software translation table.  Hardware
// translation stays disabled (`SYS_IOMMU_ACTIVATE` returns 0) until the VT-d
// backend is validated.

/// Query the platform IOMMU summary.
///
/// - `out_ptr`: pointer to a writable [`strat9_abi::iommu::IommuInfo`]
///
/// Returns `0` on success.
pub const SYS_IOMMU_INFO: usize = 520;

/// Create (or look up) the IOMMU domain bound to a PCI function.
///
/// - `sbdf`: packed `segment:16 | bus:8 | device:5 | function:3`
///
/// Returns an `IommuDomain` capability handle on success.
pub const SYS_IOMMU_DOMAIN_CREATE: usize = 521;

/// Destroy an IOMMU domain and revoke all of its mappings.
///
/// - `handle`: `IommuDomain` capability handle
///
/// Returns `0` on success.
pub const SYS_IOMMU_DOMAIN_DESTROY: usize = 522;

/// Map physical memory into a domain.
///
/// - `handle`: `IommuDomain` capability handle
/// - `desc_ptr`: pointer to a [`strat9_abi::iommu::IommuMapDesc`]
///
/// Returns `0` on success.
pub const SYS_IOMMU_MAP: usize = 523;

/// Remove mappings covering `[iova, iova + len)`.
///
/// - `handle`: `IommuDomain` capability handle
/// - `iova`, `len`: page-aligned range
///
/// Returns the number of removed mappings.
pub const SYS_IOMMU_UNMAP: usize = 524;

/// Translate an IOVA with the software table.
///
/// Returns the physical address, or `-ENOENT` when unmapped.
pub const SYS_IOMMU_TRANSLATE: usize = 525;

/// Attempt to enable hardware translation.
///
/// Returns `1` when translation is active, `0` when the backend is not ready.
pub const SYS_IOMMU_ACTIVATE: usize = 526;

/// Query one domain's identity and counters.
///
/// - `handle`: `IommuDomain` capability handle
/// - `out_ptr`: pointer to a writable [`strat9_abi::iommu::IommuDomainInfo`]
pub const SYS_IOMMU_DOMAIN_INFO: usize = 529;

/// Pop one fault record from the bounded global queue.
///
/// - `out_ptr`: pointer to a writable [`strat9_abi::iommu::IommuFault`]
///
/// Returns `1` when a record was written, `0` when the queue is empty.
pub const SYS_IOMMU_FAULT_NEXT: usize = 527;

/// Control an existing domain.
///
/// - `handle`: `IommuDomain` capability handle
/// - `command`: 0=quiesce, 1=resume, 2=detach, 3=refill fault budget,
///   4=set fault policy (`arg3` is the policy)
pub const SYS_IOMMU_DOMAIN_CTL: usize = 528;

/// Batch `SYS_IOMMU_MAP`: `count` [`strat9_abi::iommu::IommuMapDesc`] entries.
pub const SYS_IOMMU_MAP_BATCH: usize = 530;

/// Batch unmap: `count` entries where `iova`/`len` are used.
pub const SYS_IOMMU_UNMAP_BATCH: usize = 531;

/// Global IOMMU counters.
///
/// - `out_ptr`: pointer to a writable [`strat9_abi::iommu::IommuStats`]
pub const SYS_IOMMU_STATS: usize = 532;

/// List the coarse IOMMU groups derived from the DMAR.
///
/// - `out_ptr`: array of [`strat9_abi::iommu::IommuGroupInfo`]
/// - `max_entries`: capacity of the array
///
/// Returns the number of entries written.
pub const SYS_IOMMU_GROUPS: usize = 533;

/// List the firmware-reserved regions (RMRR/IVMD).
///
/// - `out_ptr`: array of [`strat9_abi::iommu::IommuReservedRegion`]
/// - `max_entries`: capacity of the array
pub const SYS_IOMMU_RESERVED: usize = 534;

/// Allocate an IRTE and return the MSI message to program.
///
/// - `sbdf`: packed segment/bus/device/function
/// - `vector`: IDT vector
/// - `out_ptr`: pointer to a writable [`strat9_abi::iommu::IommuMsi`]
///
/// Requires interrupt remapping to be active; returns `-ENOTSUP` otherwise.
pub const SYS_PCI_MSI_ALLOC: usize = 535;

/// Free an IRTE previously allocated with `SYS_PCI_MSI_ALLOC`.
pub const SYS_PCI_MSI_FREE: usize = 536;

/// Check file accessibility using the real user/group IDs.
///
/// - `path_ptr`: pointer to the path string
/// - `path_len`: length of the path
/// - `mode`: accessibility check (`F_OK`=0, `R_OK`=4, `W_OK`=2, `X_OK`=1)
///
/// Returns `0` if the file is accessible, `-EACCES` or `-ENOENT` otherwise.
/// Prefer `SYS_FACCESSAT` for new code : this syscall is provided for
/// POSIX compatibility.
pub const SYS_ACCESS: usize = 413;

// ── Block 420-429: Volumes / Block Devices ──────────────────────────────────

/// Read data from a block device volume.
///
/// - `handle`: volume capability handle
/// - `offset`: byte offset into the volume
/// - `buf_ptr`: buffer to receive the data
/// - `buf_len`: number of bytes to read
///
/// Returns the number of bytes read.
pub const SYS_VOLUME_READ: usize = 420;

/// Write data to a block device volume.
///
/// - `handle`: volume capability handle
/// - `offset`: byte offset into the volume
/// - `buf_ptr`: pointer to the data buffer
/// - `buf_len`: number of bytes to write
///
/// Returns the number of bytes written.
pub const SYS_VOLUME_WRITE: usize = 421;

/// Query information about a block device volume.
///
/// - `handle`: volume capability handle
/// - `out_ptr`: pointer to a `VolumeInfo` struct (size, block size, etc.)
///
/// Returns `0` on success.
pub const SYS_VOLUME_INFO: usize = 422;

// ── Block 430-461: VFS Extended ─────────────────────────────────────────────

/// Read directory entries from an open directory.
///
/// - `fd`: directory file descriptor
/// - `buf_ptr`: buffer to receive `DirEntry` structs
/// - `buf_len`: size of the buffer
///
/// Returns the number of bytes read. Returns `0` when all entries
/// have been read (end of directory).
pub const SYS_GETDENTS: usize = 430;

/// Create a pipe pair for inter-process communication.
///
/// - `fds_ptr`: pointer to receive two file descriptors (read end, write end)
///
/// Returns `0` on success. The pipe provides unidirectional byte stream IPC.
pub const SYS_PIPE: usize = 431;

/// Duplicate a file descriptor.
///
/// - `old_fd`: file descriptor to duplicate
///
/// Returns the new file descriptor (lowest available).
pub const SYS_DUP: usize = 432;

/// Duplicate a file descriptor to a specific number.
///
/// - `old_fd`: file descriptor to duplicate
/// - `new_fd`: desired new file descriptor number
///
/// If `new_fd` is already open, it is closed first. Returns `new_fd`.
pub const SYS_DUP2: usize = 433;

/// Change the current working directory by path.
///
/// - `path_ptr`: pointer to the new directory path
/// - `path_len`: length of the path
pub const SYS_CHDIR: usize = 440;

/// Change the current working directory by file descriptor.
///
/// - `fd`: file descriptor of an open directory
pub const SYS_FCHDIR: usize = 441;

/// Get the current working directory.
///
/// - `buf_ptr`: buffer to receive the path string
/// - `buf_len`: size of the buffer
///
/// Returns the number of bytes written (excluding null terminator).
pub const SYS_GETCWD: usize = 442;

/// Perform device-specific I/O control operations.
///
/// - `fd`: file descriptor
/// - `cmd`: device-specific command code
/// - `arg`: command-specific argument
///
/// The behavior depends entirely on the device driver.
pub const SYS_IOCTL: usize = 443;

/// Set the file mode creation mask.
///
/// - `mask`: new umask value (e.g., `0o022`)
///
/// Returns the previous umask. New files are created with
/// `mode & ~umask`.
pub const SYS_UMASK: usize = 444;

/// Delete a file by path.
///
/// - `path_ptr`: pointer to the file path
/// - `path_len`: length of the path
pub const SYS_UNLINK: usize = 445;

/// Remove an empty directory by path.
///
/// - `path_ptr`: pointer to the directory path
/// - `path_len`: length of the path
pub const SYS_RMDIR: usize = 446;

/// Create a directory by path.
///
/// - `path_ptr`: pointer to the directory path
/// - `path_len`: length of the path
/// - `mode`: permission mode (e.g., `0o755`)
pub const SYS_MKDIR: usize = 447;

/// Rename or move a file.
///
/// - `old_ptr`: pointer to the old path
/// - `old_len`: length of the old path
/// - `new_ptr`: pointer to the new path
/// - `new_len`: length of the new path
///
/// Atomic operation : either succeeds completely or fails.
pub const SYS_RENAME: usize = 448;

/// Create a hard link to an existing file.
///
/// - `old_ptr`: pointer to the existing file path
/// - `old_len`: length of the existing path
/// - `new_ptr`: pointer to the new link path
/// - `new_len`: length of the new path
pub const SYS_LINK: usize = 449;

/// Create a symbolic link.
///
/// - `target_ptr`: pointer to the target path (what the link points to)
/// - `target_len`: length of the target path
/// - `link_ptr`: pointer to the link path (where the link is created)
/// - `link_len`: length of the link path
pub const SYS_SYMLINK: usize = 450;

/// Read the target of a symbolic link.
///
/// - `path_ptr`: pointer to the symlink path
/// - `path_len`: length of the path
/// - `buf_ptr`: buffer to receive the target path
/// - `buf_len`: size of the buffer
///
/// Returns the number of bytes placed in the buffer.
pub const SYS_READLINK: usize = 451;

/// Change file permissions by path.
///
/// - `path_ptr`: pointer to the file path
/// - `path_len`: length of the path
/// - `mode`: new permission mode (e.g., `0o644`)
pub const SYS_CHMOD: usize = 452;

/// Change file permissions by file descriptor.
///
/// - `fd`: file descriptor
/// - `mode`: new permission mode
pub const SYS_FCHMOD: usize = 453;

/// Truncate a file to a specified length by path.
///
/// - `path_ptr`: pointer to the file path
/// - `path_len`: length of the path
/// - `len`: desired file length in bytes
pub const SYS_TRUNCATE: usize = 454;

/// Truncate a file to a specified length by file descriptor.
///
/// - `fd`: file descriptor
/// - `len`: desired file length in bytes
pub const SYS_FTRUNCATE: usize = 455;

/// Read from a file descriptor at a specific offset.
///
/// - `fd`: file descriptor
/// - `buf_ptr`: buffer to receive the data
/// - `buf_len`: number of bytes to read
/// - `offset`: byte offset in the file
///
/// Returns the number of bytes read. The file position is not changed.
pub const SYS_PREAD: usize = 456;

/// Write to a file descriptor at a specific offset.
///
/// - `fd`: file descriptor
/// - `buf_ptr`: pointer to the data buffer
/// - `buf_len`: number of bytes to write
/// - `offset`: byte offset in the file
///
/// Returns the number of bytes written. The file position is not changed.
pub const SYS_PWRITE: usize = 457;

/// Synchronize a file's in-core state with storage.
///
/// - `fd`: file descriptor
pub const SYS_FSYNC: usize = 458;

/// Synchronize file data (not metadata) with storage.
///
/// - `fd`: file descriptor
pub const SYS_FDATASYNC: usize = 459;

// ── Block 460-461: Poll / I/O Multiplexing ──────────────────────────────────

/// Poll multiple file descriptors for events.
///
/// - `fds_ptr`: pointer to an array of `PollFd` structs
/// - `nfds`: number of file descriptors in the array
/// - `timeout_ms`: maximum wait time in milliseconds (-1 = infinite, 0 = return immediately)
///
/// Returns the number of file descriptors with events, or `0` on timeout.
pub const SYS_POLL: usize = 460;

/// Poll with signal mask (ppoll).
///
/// - `fds_ptr`: pointer to an array of `PollFd` structs
/// - `nfds`: number of file descriptors
/// - `timeout_ptr`: pointer to a `Timespec` struct (0 = return immediately)
/// - `sigmask_ptr`: pointer to signal set to temporarily unblock during poll
///
/// Returns the number of file descriptors with events.
pub const SYS_PPOLL: usize = 461;

// ── Block 462-469: *at() Syscalls (FD-Relative Path Resolution) ─────────────
//
// These syscalls resolve paths relative to a directory file descriptor
// instead of the process CWD. They are the POSIX-standard way to open,
// stat, and manipulate files safely in multi-threaded programs.
//
// Special `dirfd` values:
//   AT_FDCWD (-100) : use the process's current working directory
//   >= 0            : use the opened directory referenced by this fd

/// Base directory for *at() syscalls: use the process CWD.
pub const AT_FDCWD: i64 = -100;

/// Open a file relative to a directory FD.
///
/// - `dirfd`: directory file descriptor (or `AT_FDCWD`)
/// - `path_ptr`: pointer to the path string
/// - `path_len`: length of the path
/// - `flags`: open flags
///
/// Returns a file descriptor. If `path_ptr` is absolute, `dirfd` is ignored.
pub const SYS_OPENAT: usize = 462;

/// Get file status relative to a directory FD.
///
/// - `dirfd`: directory file descriptor (or `AT_FDCWD`)
/// - `path_ptr`: pointer to the path string
/// - `path_len`: length of the path
/// - `stat_ptr`: pointer to a `FileStat` struct
/// - `flags`: flags (`AT_SYMLINK_NOFOLLOW` to not follow symlinks)
///
/// Returns `0` on success.
pub const SYS_FSTATAT: usize = 463;

/// Delete a file relative to a directory FD.
///
/// - `dirfd`: directory file descriptor (or `AT_FDCWD`)
/// - `path_ptr`: pointer to the file path
/// - `path_len`: length of the path
/// - `flags`: flags (`AT_REMOVEDIR` to remove a directory instead of a file)
pub const SYS_UNLINKAT: usize = 464;

/// Rename or move a file between two directory FDs.
///
/// - `olddirfd`: source directory FD (or `AT_FDCWD`)
/// - `old_ptr`: pointer to the source path
/// - `old_len`: length of the source path
/// - `newdirfd`: destination directory FD (or `AT_FDCWD`)
/// - `new_ptr`: pointer to the destination path
/// - `new_len`: length of the destination path
///
/// Source and destination can be on different mount points (atomic if same FS).
pub const SYS_RENAMEAT: usize = 465;

/// Create a directory relative to a directory FD.
///
/// - `dirfd`: directory file descriptor (or `AT_FDCWD`)
/// - `path_ptr`: pointer to the directory path
/// - `path_len`: length of the path
/// - `mode`: permission mode (e.g., `0o755`)
pub const SYS_MKDIRAT: usize = 466;

/// Read the target of a symbolic link relative to a directory FD.
///
/// - `dirfd`: directory file descriptor (or `AT_FDCWD`)
/// - `path_ptr`: pointer to the symlink path
/// - `path_len`: length of the path
/// - `buf_ptr`: buffer to receive the target path
/// - `buf_len`: size of the buffer
///
/// Returns the number of bytes placed in the buffer.
pub const SYS_READLINKAT: usize = 467;

/// Check file accessibility relative to a directory FD.
///
/// - `dirfd`: directory file descriptor (or `AT_FDCWD`)
/// - `path_ptr`: pointer to the path string
/// - `path_len`: length of the path
/// - `mode`: accessibility check (`R_OK`=4, `W_OK`=2, `X_OK`=1, `F_OK`=0)
/// - `flags`: flags (currently unused, pass 0)
///
/// Returns `0` if the file is accessible, `-EACCES` or `-ENOENT` otherwise.
/// This is the preferred way to check file access : it avoids TOCTOU races
/// that `SYS_ACCESS` can have when paths are resolved relative to CWD.
pub const SYS_FACCESSAT: usize = 468;

/// Set file access/modification timestamps by path (`utimensat`-like).
///
/// - `path_ptr`: pointer to the file path
/// - `path_len`: length of the path
/// - `times_ptr`: pointer to `[TimeSpec; 2]` (`atime`, `mtime`), or `0` to set
///   both to the current time. A `tv_nsec` of `UTIME_NOW` / `UTIME_OMIT`
///   (see `ipc_payload`) selects "now" / "leave unchanged" for that entry.
/// - `flags`: currently unused, pass 0
///
/// The change time (`ctime`) is always set to the current time.
pub const SYS_UTIMENSAT: usize = 469;

// ── Block 500-599: Time / Alarms ────────────────────────────────────────────

/// Get the current time of a clock.
///
/// - `clock_id`: clock identifier (`CLOCK_REALTIME`, `CLOCK_MONOTONIC`, etc.)
/// - `tp_ptr`: pointer to a `Timespec` struct to receive the time
///
/// Returns `0` on success.
pub const SYS_CLOCK_GETTIME: usize = 500;

/// Suspend execution for a specified duration.
///
/// - `req_ptr`: pointer to a `Timespec` struct (requested sleep time)
/// - `rem_ptr`: pointer to receive the remaining time (0 = ignore)
///
/// Returns `0` on success. The actual sleep may be shorter due to
/// signal delivery.
pub const SYS_NANOSLEEP: usize = 501;

/// Suspend execution on a specific clock.
///
/// - `clock_id`: clock to use for the sleep
/// - `flags`: `TIMER_ABSTIME` (1) for absolute time, 0 for relative
/// - `req_ptr`: pointer to a `Timespec` struct
/// - `rem_ptr`: pointer to receive the remaining time (0 = ignore)
///
/// Returns `0` on success.
pub const SYS_CLOCK_NANOSLEEP: usize = 502;

// ── Block 600-699: Debug / Profiling / Random / Robust List ────────────────

/// Write a debug message to the kernel log (serial console).
///
/// - `msg_ptr`: pointer to the message string
/// - `msg_len`: length of the message
///
/// The message is written to the serial port and optionally to the
/// VGA framebuffer if debug output is enabled.
pub const SYS_DEBUG_LOG: usize = 600;

/// Fill a buffer with cryptographically secure random bytes.
///
/// - `buf`: pointer to the buffer to fill
/// - `len`: number of random bytes to generate
/// - `flags`: `GRND_RANDOM` (1) for /dev/random behavior, 0 for /dev/urandom
///
/// Returns the number of bytes written. Uses RDRAND/RDSEED when available.
pub const SYS_GETRANDOM: usize = 601;

// ── Block 602-609: kernel tracing ──────────────────────────────────────────
//
// The kernel already records per-CPU events for memory management. These
// syscalls expose the IPC/scheduling/IRQ/syscall categories to an
// administrative tracing daemon. All calls require silo-admin capability:
// trace records contain kernel RIPs, task ids and wake deadlines.

/// Configure or query the kernel trace subsystem.
///
/// - `cmd`: `TRACE_CTL_*`
/// - `arg`: command-specific (mask, or pointer to [`crate::data::TraceStats`])
///
/// Returns the previous mask for `SET_MASK`, the current mask for `GET_MASK`,
/// and `0` otherwise.
pub const SYS_TRACE_CTL: usize = 602;

/// Copy trace events to userspace.
///
/// - `out_ptr`: pointer to an array of [`crate::data::TraceRecord`]
/// - `max_records`: capacity of the array (clamped by the kernel)
/// - `flags`: reserved, must be 0
///
/// Returns the number of records written. Events are ordered by global
/// sequence number; the oldest per-CPU events may have been overwritten by
/// the ring buffer.
pub const SYS_TRACE_READ: usize = 603;

/// Set the guest TSC offset added by hardware (`VMCS.TSC_OFFSET` or
/// `VMCB.TSC_OFFSET`) for one vCPU, applied at the next `RUN`.
///
/// `arg1` = VCPU capability handle (write capability required),
/// `arg2` = 64-bit two's-complement offset added to the guest timestamp
/// counter. Returns 0.
pub const SYS_VMM_SET_VCPU_TSC_OFFSET: usize = 604;

/// Open a cold local migration session on a world.
///
/// `arg1` = VMM capability handle, `arg2` = direction
/// ([`crate::vmm::migration_direction`]). Returns a `VmmMigration` capability
/// handle bound to this world, direction and session.
pub const SYS_VMM_MIG_OPEN: usize = 617;

/// Advance/abort a migration session ([`crate::vmm::VmmMigrationCtl`]).
///
/// `arg1` = migration capability handle, `arg2` = user pointer to
/// [`crate::vmm::VmmMigrationCtl`]. Returns 0.
pub const SYS_VMM_MIG_CTL: usize = 618;

/// Read the next chunk (<= 1 MiB) of the source migration stream.
///
/// `arg1` = migration capability handle, `arg2` = output pointer,
/// `arg3` = length. Returns bytes written (0 at end of stream).
pub const SYS_VMM_MIG_READ: usize = 619;

/// Append a chunk (<= 1 MiB) to the target migration stream.
///
/// `arg1` = migration capability handle, `arg2` = input pointer,
/// `arg3` = length. Returns 0.
pub const SYS_VMM_MIG_WRITE: usize = 620;

/// Read [`crate::vmm::VmmMigrationStatus`] of a migration session.
///
/// `arg1` = migration capability handle, `arg2` = output pointer. Returns 0.
pub const SYS_VMM_MIG_STATUS: usize = 621;

/// `SYS_TRACE_CTL` command: set the trace mask to `arg`, return the old mask.
pub const TRACE_CTL_SET_MASK: u32 = 0;
/// `SYS_TRACE_CTL` command: read the current trace mask.
pub const TRACE_CTL_GET_MASK: u32 = 1;
/// `SYS_TRACE_CTL` command: clear all per-CPU trace rings.
pub const TRACE_CTL_CLEAR: u32 = 2;
/// `SYS_TRACE_CTL` command: write [`crate::data::TraceStats`] to `arg`.
pub const TRACE_CTL_STATS: u32 = 3;

/// Trace category: IPC send.
pub const TRACE_CAT_IPC_SEND: u64 = 1 << 8;
/// Trace category: IPC receive.
pub const TRACE_CAT_IPC_RECV: u64 = 1 << 9;
/// Trace category: synchronous IPC call.
pub const TRACE_CAT_IPC_CALL: u64 = 1 << 10;
/// Trace category: IPC reply.
pub const TRACE_CAT_IPC_REPLY: u64 = 1 << 11;
/// Trace category: any IPC event.
pub const TRACE_CAT_IPC_ALL: u64 =
    TRACE_CAT_IPC_SEND | TRACE_CAT_IPC_RECV | TRACE_CAT_IPC_CALL | TRACE_CAT_IPC_REPLY;

/// Trace category: a task blocks.
pub const TRACE_CAT_SCHED_BLOCK: u64 = 1 << 16;
/// Trace category: a task is woken.
pub const TRACE_CAT_SCHED_WAKE: u64 = 1 << 17;
/// Trace category: a context switch.
pub const TRACE_CAT_SCHED_SWITCH: u64 = 1 << 18;
/// Trace category: any scheduling event.
pub const TRACE_CAT_SCHED_ALL: u64 =
    TRACE_CAT_SCHED_BLOCK | TRACE_CAT_SCHED_WAKE | TRACE_CAT_SCHED_SWITCH;

/// Trace category: syscall entry (payload: syscall number).
pub const TRACE_CAT_SYSCALL_ENTER: u64 = 1 << 24;
/// Trace category: syscall exit (payload: raw return value).
pub const TRACE_CAT_SYSCALL_EXIT: u64 = 1 << 25;
/// Trace category: any syscall event.
pub const TRACE_CAT_SYSCALL_ALL: u64 = TRACE_CAT_SYSCALL_ENTER | TRACE_CAT_SYSCALL_EXIT;

/// Trace category: interrupt entry.
pub const TRACE_CAT_IRQ_ENTER: u64 = 1 << 32;
/// Trace category: interrupt exit.
pub const TRACE_CAT_IRQ_EXIT: u64 = 1 << 33;
/// Trace category: any IRQ event.
pub const TRACE_CAT_IRQ_ALL: u64 = TRACE_CAT_IRQ_ENTER | TRACE_CAT_IRQ_EXIT;

/// Set the robust futex list head for the current thread.
///
/// - `head`: pointer to the first `RobustListHead` struct
/// - `len`: length of the list in bytes
///
/// The kernel walks this list on thread exit to wake any futex waiters.
pub const SYS_SET_ROBUST_LIST: usize = 610;

/// Get the robust futex list head for a process.
///
/// - `pid`: target process ID (0 = current)
/// - `head_ptr`: pointer to receive the list head address
/// - `len_ptr`: pointer to receive the list length
pub const SYS_GET_ROBUST_LIST: usize = 611;

/// Query the calling task's action privileges.
///
/// - `out_ptr`: pointer to a `PrivilegeStateData` structure (128 bytes)
///
/// Returns `0` on success.
pub const SYS_PRIV_QUERY: usize = 612;
/// Raise privileges from the permitted set into the effective set.
///
/// - `mask_ptr`: pointer to a `PrivilegeMask` structure (32 bytes)
///
/// Returns `0` on success, `-EPERM` when a requested privilege is not permitted.
pub const SYS_PRIV_RAISE: usize = 613;
/// Lower privileges: remove them from the effective set only.
///
/// - `mask_ptr`: pointer to a `PrivilegeMask` structure (32 bytes)
///
/// Returns `0` on success, or `-EFAULT` on an invalid pointer.
pub const SYS_PRIV_LOWER: usize = 614;
/// Permanently revoke privileges from every set (effective, permitted,
/// inheritable and limit).
///
/// - `mask_ptr`: pointer to a `PrivilegeMask` structure (32 bytes)
///
/// Returns `0` on success, or `-EFAULT` on an invalid pointer.
pub const SYS_PRIV_DROP: usize = 615;

// ── Block 700-799: Module Management (.cmod) ────────────────────────────────

/// Load a kernel module from a CMOD binary.
///
/// - `path_ptr`: pointer to the module path string
/// - `path_len`: length of the path
///
/// Returns a module ID on success. The module is loaded into the kernel
/// address space and its init function is called.
pub const SYS_MODULE_LOAD: usize = 700;

/// Unload a previously loaded kernel module.
///
/// - `module_id`: module ID from `SYS_MODULE_LOAD`
///
/// Calls the module's cleanup function, then unmaps its memory.
/// Returns `0` on success.
pub const SYS_MODULE_UNLOAD: usize = 701;

/// Look up a symbol address in a loaded kernel module.
///
/// - `module_id`: module ID
/// - `name_ptr`: pointer to the null-terminated symbol name
/// - `name_len`: length of the symbol name
///
/// Returns the virtual address of the symbol, or `0` if not found.
pub const SYS_MODULE_GET_SYMBOL: usize = 702;

/// List all loaded kernel modules.
///
/// - `out_ptr`: buffer to receive `ModuleInfo` structs
/// - `max_count`: maximum number of modules to return
///
/// Returns the number of modules written to the buffer.
pub const SYS_MODULE_QUERY: usize = 703;

// ── Block 800-899: Silo Management ─────────────────────────────────────────

/// Create a new silo (process isolation container).
///
/// Returns a silo ID on success. The silo starts in a stopped state
/// and must be configured and started with subsequent syscalls.
pub const SYS_SILO_CREATE: usize = 800;

/// Configure a silo's properties.
///
/// - `silo_id`: silo to configure
/// - `key_ptr`: pointer to the configuration key string
/// - `key_len`: length of the key
/// - `val_ptr`: pointer to the configuration value string
/// - `val_len`: length of the value
///
/// Configuration keys include: `mode` (OctalMode), `mem_max`, `mem_usage_bytes`.
pub const SYS_SILO_CONFIG: usize = 801;

/// Attach a kernel module to a silo.
///
/// - `silo_id`: target silo
/// - `module_id`: module ID from `SYS_MODULE_LOAD`
///
/// The module runs inside the silo's address space and can be started
/// with `SYS_SILO_START`.
pub const SYS_SILO_ATTACH_MODULE: usize = 802;

/// Start a silo (begin execution of its attached module).
///
/// - `silo_id`: silo to start
///
/// The silo's module init function is called, and the silo enters
/// the running state.
pub const SYS_SILO_START: usize = 803;

/// Request a graceful silo stop (SIGTERM for user tasks).
///
/// - `silo_id`: silo to stop
///
/// Returns `0` once requested. The silo remains Stopping until all tasks terminate.
pub const SYS_SILO_STOP: usize = 804;

/// Force-kill a silo immediately (SIGKILL).
///
/// - `silo_id`: silo to kill
///
/// Tasks are forcibly terminated; scheduler cleanup completes asynchronously.
/// Use `SYS_SILO_STOP` to give user tasks a chance to handle SIGTERM.
pub const SYS_SILO_KILL: usize = 805;

/// Wait for the next event from a silo.
///
/// - `silo_id`: silo to monitor
/// - `out_ptr`: pointer to a `SiloEvent` struct to receive the event
///
/// Events include: state changes, faults, resource usage alerts.
/// Blocks until an event is available.
pub const SYS_SILO_EVENT_NEXT: usize = 806;

/// Suspend a running silo (freeze its threads).
///
/// - `silo_id`: silo to suspend
pub const SYS_SILO_SUSPEND: usize = 807;

/// Resume a suspended silo.
///
/// - `silo_id`: silo to resume
pub const SYS_SILO_RESUME: usize = 808;

/// Restrict syscalls available to a silo (pledge).
///
/// - `promises_ptr`: pointer to the octal mode value string
/// - `promises_len`: length of the string
///
/// The new mode must be a subset of the current mode (monotonic restriction).
/// Once pledged, the silo cannot gain additional capabilities.
pub const SYS_SILO_PLEDGE: usize = 809;

/// Restrict filesystem access for a silo (unveil).
///
/// - `path_ptr`: pointer to the path to reveal
/// - `path_len`: length of the path
/// - `perms_ptr`: pointer to the permissions string (e.g., "rwx")
/// - `perms_len`: length of the permissions string
///
/// Only paths that have been unveiled are accessible. Once a path is
/// unveiled, the silo cannot unveil additional paths (monotonic).
pub const SYS_SILO_UNVEIL: usize = 810;

/// Enter sandbox mode (irreversible).
///
/// After this call, the silo cannot:
/// - Gain new capabilities (pledge is locked)
/// - Access new filesystem paths (unveil is locked)
/// - Execute certain privileged syscalls
///
/// This is a one-way operation : there is no way to exit sandbox mode.
pub const SYS_SILO_ENTER_SANDBOX: usize = 811;

/// Rename a silo.
///
/// - `silo_id`: silo to rename
/// - `name_ptr`: pointer to the new name string
/// - `name_len`: length of the new name
///
/// The name is used for display and debugging purposes.
pub const SYS_SILO_RENAME: usize = 812;

/// Start a strate with an instance name. Arguments: silo handle, name pointer, name length.
/// Existing SYS_SILO_START remains a one-argument syscall.
pub const SYS_SILO_START_NAMED: usize = 813;

/// Configure the argv/environment/working directory used when starting a silo.
///
/// - `handle`: silo capability handle (admin or write permission)
/// - `launch_ptr`: pointer to a [`crate::data::SiloLaunch`] structure
///
/// Applies while the silo is not running. The buffers stay owned by the
/// caller and are copied into the kernel before the syscall returns. In
/// addition to argv/env the structure carries `cwd`, the container `rootfs`
/// prefix and `root_flags` (bit 0 read-only), UTS `hostname`/`domainname`,
/// `uid`/`gid`, `namespace_flags` (`NS_FLAG_*`: PID/UTS/mount/IPC/network/
/// user/cgroup/time), `seccomp_default`/`seccomp_rules_*` (syscall
/// allow/errno/kill rules), and an array of
/// [`SiloMountDesc`](crate::data::SiloMountDesc) bind/tmpfs mounts (bit 0
/// read-only, bit 1 tmpfs). Returns `0` on success.
pub const SYS_SILO_SET_LAUNCH: usize = 815;

/// Destroy a silo and release everything it owns.
///
/// - `silo_handle`: capability handle of the silo to destroy
///
/// The silo must be quiescent: it must not be running, and no task of it may
/// remain. The kernel removes it from the silo table, drops its attached
/// module from the module registry and returns the destroyed SID. Requires the
/// silo admin capability.
pub const SYS_SILO_DESTROY: usize = 814;

// ── Block 900: ABI Introspection ────────────────────────────────────────────

/// Query the ABI version.
///
/// No parameters.
///
/// Returns `(major << 16) | minor`. For example, version 1.2 returns
/// `0x0001_0002`. Userspace can use this to check for ABI compatibility
/// before making syscalls.
pub const SYS_ABI_VERSION: usize = 900;

/// Read the kernel boot command line.
///
/// - `buf_ptr`: user buffer to receive the command line bytes
/// - `buf_len`: capacity of `buf_ptr` in bytes
///
/// Returns the full command line length (like `snprintf`), even when it is
/// larger than `buf_len`. Copies `min(len, buf_len)` bytes; the bytes are not
/// required to be NUL-terminated.
pub const SYS_GETCMDLINE: usize = 901;

/// Reboot or power off the machine.
///
/// - `how`: `0` = reboot, `1` = power off
///
/// Returns only on failure; any other `how` value returns `-EINVAL`.
pub const SYS_REBOOT: usize = 902;

/// Grant per-subsystem access to a silo.
///
/// - `silo_handle`: silo capability handle (read/write, admin required)
/// - `desc_ptr`: user pointer to an array of [`SiloGrantDesc`]
/// - `count`: number of descriptors (1..=32)
///
/// Each descriptor grants PATH, IRQ, PCI or DMA access. Enforcement is
/// deny-by-default once a silo declares a grant of that kind; a silo with no
/// grant of a kind keeps the previous unrestricted behavior.
pub const SYS_SILO_GRANT: usize = 903;

/// Clear the grant set of a silo.
///
/// - `silo_handle`: silo capability handle (read/write, admin required)
///
/// Admin-only. Empties every PATH/IRQ/PCI/DMA grant previously applied with
/// [`SYS_SILO_GRANT`], so a stopped silo can replace its grant set before it
/// is restarted. Only valid while the silo has no live tasks: the silo must be
/// `Created`, `Ready`, `Stopped` or `Crashed`; a `Running` or `Paused` silo
/// returns `-EINVAL`.
pub const SYS_SILO_GRANT_RESET: usize = 904;

// ── Block 560-593: s9vm virtualization ───────────────────────────────────────
//
// The surface grew append-only from the original P0 block. Numbers 570-579
// carry vCPU/lifecycle control, 580-583 console and boot data, 584-589
// introspection, and 590-593 the guest boot hand-off. No number is reused.

/// Create a virtual world. Arguments: name pointer, name length, silo id.
/// Returns an opaque VMM capability handle. Snapshot structures may expose a
/// diagnostic `vmm_id`, but that identifier is not a capability handle and is
/// never accepted in place of one.
pub const SYS_VMM_CREATE: usize = 560;

/// Destroy a virtual world and all its vCPUs. Argument: VMM capability handle
/// (revoke permission required).
pub const SYS_VMM_DESTROY: usize = 561;

/// Map memory into a world's second-level translation.
/// Arguments: VMM capability handle, guest physical address, length,
/// permissions, memory type.
pub const SYS_VMM_MAP_MEM: usize = 562;

/// Write a vCPU register block. Arguments: VCPU capability handle, pointer to
/// VmmRegs.
pub const SYS_VMM_SET_REGS: usize = 563;

/// Read a vCPU register block. Arguments: VCPU capability handle, pointer to
/// VmmRegs.
pub const SYS_VMM_GET_REGS: usize = 564;

/// Run a vCPU until its next policy exit. Argument: VCPU capability handle.
///
/// Blocking: returns once the exit event has been queued, or when the kernel
/// run timeout expires (10 s). A timeout returns `ETIMEDOUT`; the vCPU may
/// still be busy at that point, so the caller must destroy the world (or the
/// vCPU) instead of retrying forever. The kernel logs the vCPU task state when
/// it happens, which is the diagnostic to collect.
pub const SYS_VMM_RUN: usize = 565;

/// Inject an interrupt into a vCPU. Arguments: VCPU capability handle, vector.
pub const SYS_VMM_INJECT_IRQ: usize = 566;

/// Read the next exit event of a world. Arguments: VMM capability handle, pointer to
/// VmmExitEvent. Returns 1 when an event was written, 0 when the queue is
/// empty.
pub const SYS_VMM_EXIT_HANDLER: usize = 567;

/// Wait for a vCPU wake-up (interrupt, exit, timer). Arguments: VCPU
/// capability handle, timeout in nanoseconds. Returns 1 if an exit event is
/// pending, 0 on timeout.
pub const SYS_VMM_IRQ_WAIT: usize = 568;

/// Query a world snapshot. Arguments: VMM capability handle (0 = global
/// summary, silo admin only), pointer to VmmInfo.
pub const SYS_VMM_INFO: usize = 569;

/// Create a vCPU in a world. Arguments: VMM capability handle, APIC id.
/// Returns an opaque VCPU capability handle.
pub const SYS_VMM_CREATE_VCPU: usize = 570;

/// Destroy a vCPU. Argument: VCPU capability handle (revoke permission
/// required).
pub const SYS_VMM_DESTROY_VCPU: usize = 571;

/// Program the device translation domain (IOMMU) of a world.
///
/// Arguments: VMM capability handle (write permission required), pointer to a
/// [`strat9_abi::vmm::VmmIommuMap`] request. `flags` selects
/// [`strat9_abi::vmm::iommu_flags::MAP`] or
/// [`strat9_abi::vmm::iommu_flags::UNMAP`], optionally with
/// [`strat9_abi::vmm::iommu_flags::REQUIRE_2M`].
///
/// For `MAP` the kernel resolves every IOVA page of the request through the
/// world's guest memory (the IOVA must be backed by mapped guest RAM),
/// installs 4 KiB or 2 MiB leaves in the world's IOMMU domain and binds the
/// device identifier to that domain. For `UNMAP` the range must have been
/// installed by a matching call. No host physical address and no kernel object
/// is ever returned to userspace.
///
/// Errors: `EINVAL` (invalid range/flags/permissions/alignment), `EEXIST`
/// (overlap), `ENOENT` (IOVA not backed by the world's guest memory, or
/// nothing to unmap), `ENOMEM` (domain/leaf quota), `EBADF` (unknown world or
/// domain). The per-call length is bounded by
/// [`strat9_abi::vmm::VMM_IOMMU_MAX_MAP_BYTES`].
pub const SYS_VMM_MAP_IOMMU: usize = 572;

/// Set the guest CPU description of a world. Arguments: VMM capability handle
/// (write permission required), pointer to a [`strat9_abi::vmm::VmmCpuidPolicy`].
/// The policy is per world and applies from the next guest entry.
pub const SYS_VMM_SET_CPUID_POLICY: usize = 573;

/// Reserved: read per-exit statistics.
pub const SYS_VMM_GET_EXIT_STATS: usize = 574;

/// Pause a world: `RUN` returns `EAGAIN` until resumed. Argument: VMM
/// capability handle.
pub const SYS_VMM_PAUSE: usize = 575;

/// Resume a paused world. Argument: VMM capability handle.
pub const SYS_VMM_RESUME: usize = 576;

/// Set the soft CPU affinity mask of a vCPU. Arguments: VCPU capability
/// handle (write permission required), CPU bitmask (`0` = no preference;
/// bit `N` = CPU `N` preferred).
pub const SYS_VMM_SET_AFFINITY: usize = 577;

/// Inject an NMI into a vCPU (delivered at the next `RUN`). Argument: VCPU
/// capability handle.
pub const SYS_VMM_INJECT_NMI: usize = 578;

/// Dump the engine state to the kernel log (diagnostic). Argument: VMM
/// capability handle (silo admin only).
pub const SYS_VMM_DEBUG_DUMP: usize = 579;

/// Complete the last exit reported for a vCPU after the policy emulated it.
///
/// Arguments: VCPU capability handle, value, RIP advance in bytes (0 for exits
/// that already advanced RIP, such as I/O instructions). The value is written
/// to the guest's RAX (for `IN`/MMIO reads); the advance is added to the guest
/// RIP (for exits whose instruction must be restarted after emulation, such as
/// EPT violations). Returns 0.
pub const SYS_VMM_EXIT_COMPLETE: usize = 580;

// Console I/O of a world (bytes copied to/from the caller's buffer).
/// Queues bytes for the guest console (`arg1` = world handle, `arg2` = buffer,
/// `arg3` = length). Returns the number of bytes queued.
pub const SYS_VMM_CONSOLE_INPUT: usize = 581;
/// Drains console output bytes (`arg1` = world handle, `arg2` = buffer,
/// `arg3` = capacity). Returns the number of bytes copied.
pub const SYS_VMM_CONSOLE_OUTPUT: usize = 582;
/// Writes the guest boot-information page (`arg1` = world handle, `arg2` =
/// guest-physical page address). Returns 0.
pub const SYS_VMM_BOOT_INFO: usize = 583;

// ── Block 584-593: s9vm enumeration, loading, and boot hand-off ─────────────
//
// Append-only extension of the s9vm surface. The numbering continues after
// BOOT_INFO (583): 584-585 enumerate/stat worlds, 586-587 load image/ACPI,
// 588-589 introspect vCPUs, and 590-593 publish boot parameters, modules,
// command line, and disk image.

/// Enumerate worlds into a caller-provided buffer of
/// [`strat9_abi::vmm::VmmWorldEntry`].
///
/// `arg1` = VMM capability handle: 0 lists every world and requires the silo
/// administrator capability, a non-zero handle lists the worlds owned by the
/// same silo as that world (read capability required).
/// `arg2` = buffer pointer (may be 0 when `arg3 == 0` to query the count).
/// `arg3` = capacity in entries, clamped to
/// [`strat9_abi::vmm::VMM_LIST_MAX`].
///
/// Returns the **total** number of matching worlds. At most `arg3` entries
/// are written; the difference against the return value tells the caller how
/// many entries were not stored (0 means the buffer was large enough).
pub const SYS_VMM_LIST: usize = 584;

/// Read the cumulative counters of a world.
///
/// `arg1` = VMM capability handle (read capability required),
/// `arg2` = pointer to [`strat9_abi::vmm::VmmWorldStats`]. Returns 0.
pub const SYS_VMM_STATS: usize = 585;

/// Load an ELF64 guest image into a world's guest memory.
///
/// `arg1` = VMM capability handle (write capability required),
/// `arg2` = guest-physical load base (4 KiB aligned),
/// `arg3` = pointer to the image bytes in the caller address space,
/// `arg4` = image length in bytes,
/// `arg5` = pointer to a [`strat9_abi::vmm::VmmImageInfo`] filled with the
/// relocated entry point and the loaded span.
///
/// The output pointer is validated before loading. Loading requires a world
/// with no vCPUs. A malformed image is rejected before any guest page is mapped.
/// If the engine reports an error after mapping has begun, the kernel destroys
/// the world rather than leaving residual mappings. Nothing is executed: the
/// policy sets the vCPU registers
/// from the returned entry point and then calls `RUN`. Returns 0.
pub const SYS_VMM_LOAD_IMAGE: usize = 586;

/// Write the firmware description tables (ACPI) of a world into guest memory.
///
/// `arg1` = VMM capability handle (write capability required),
/// `arg2` = guest-physical base address (16-byte aligned, conventionally
/// `0x000E_0000`).
///
/// One Local APIC entry is emitted per vCPU of the world. The window is mapped
/// read-only when it is not already backed by guest memory. Returns 0.
pub const SYS_VMM_ACPI: usize = 587;

// ── Block 588-589: s9vm per-vCPU introspection ────────────────────────────
//
// Append-only extension of the s9vm surface. The pair completes the world
// surface: `VMM_LIST` (584) enumerates worlds, `VCPU_LIST` (588) enumerates
// their vCPUs, and `VCPU_REGS` (589) publishes the register block that
// `GET_REGS` (564) already exposes, under a stable introspection number.

/// Enumerate the vCPUs reachable through a VMM capability handle into a
/// caller-provided buffer of [`strat9_abi::vmm::VmmVcpuInfo`].
///
/// `arg1` = VMM capability handle: 0 lists the vCPUs of every world and
/// requires the silo administrator capability; a non-zero handle restricts the
/// listing to that world's vCPUs (read capability required).
/// `arg2` = buffer pointer (may be 0 when `arg3 == 0` to query the count).
/// `arg3` = capacity in entries, clamped to
/// [`strat9_abi::vmm::VMM_VCPU_LIST_MAX`].
///
/// Returns the **total** number of matching vCPUs. At most `arg3` entries are
/// written; the difference against the return value tells the caller how many
/// entries were not stored (0 means the buffer was large enough).
pub const SYS_VMM_VCPU_LIST: usize = 588;

/// Read the current register block of a vCPU.
///
/// `arg1` = VCPU capability handle (read capability required),
/// `arg2` = pointer to a [`strat9_abi::vmm::VmmRegs`] that is filled with the
/// live register block of that vCPU. Returns 0.
///
/// This is the append-only counterpart of `SYS_VMM_GET_REGS` (564): both read
/// the same kernel register block, but this call belongs to the vCPU
/// introspection pair `SYS_VMM_VCPU_LIST` / `SYS_VMM_VCPU_REGS`.
pub const SYS_VMM_VCPU_REGS: usize = 589;

// ── Block 590-593: s9vm guest boot hand-off ─────────────────────────────────

/// Write the guest boot-parameter block (`s9vm/bootparams.rs`).
///
/// `arg1` = VMM capability handle (the same rights as `SYS_VMM_BOOT_INFO`),
/// `arg2` = page-aligned guest-physical address of the 1024-byte block.
///
/// The block describes the world as the guest must see it: memory map
/// (usable / reserved / ACPI-reclaimable / MMIO), ACPI RSDP address, console
/// device, and boot flags. It is checksummed so the guest can validate it.
/// Call it after `SYS_VMM_ACPI` (so the firmware tables are in place) and
/// before `RUN`. Returns 0.
pub const SYS_VMM_BOOT_PARAMS: usize = 590;

/// Load a guest module/initrd blob into a world's guest memory.
///
/// `arg1` = VMM capability handle (write capability required),
/// `arg2` = guest-physical base address (4 KiB aligned),
/// `arg3` = user pointer to the bytes,
/// `arg4` = length in bytes (non-zero, at most 16 MiB).
///
/// The range is mapped read/write and copied verbatim (the bytes are not
/// parsed as ELF; use `SYS_VMM_LOAD_IMAGE` for the kernel image). At most four
/// modules/ranges may be recorded per world. Loading requires a world with no
/// vCPUs. The range is published to the guest by `SYS_VMM_BOOT_PARAMS`. If
/// mapping/copying fails after work begins, the world is destroyed so no
/// residual mapping survives. Returns 0.
pub const SYS_VMM_LOAD_MODULE: usize = 591;

/// Store the guest kernel command line.
///
/// `arg1` = VMM capability handle (write capability required),
/// `arg2` = user pointer to the bytes,
/// `arg3` = length in bytes (at most 256).
///
/// The bytes are copied into the world and NUL-padded; the stored length is
/// authoritative (the command line is **not** NUL-terminated). The command
/// line is published to the guest by `SYS_VMM_BOOT_PARAMS`. Returns the stored
/// length.
pub const SYS_VMM_SET_CMDLINE: usize = 592;

/// Replace the contents of a world's block device with a disk image.
///
/// `arg1` = VMM capability handle (write capability required),
/// `arg2` = user pointer to the image bytes,
/// `arg3` = length in bytes: non-zero, a multiple of
/// [`strat9_abi::vmm::VMM_DISK_SECTOR_SIZE`] and at most
/// [`strat9_abi::vmm::VMM_DISK_MAX_BYTES`].
///
/// Semantics: the image is copied from the start of the disk, the following
/// bytes are zero-filled, and the device is **never shrunk**. If the image is
/// larger than the current device, the device grows to the image length; in
/// any case the capacity after the call is at least
/// [`strat9_abi::vmm::VMM_DISK_DEFAULT_BYTES`]. Bytes beyond the image are
/// zero, so a shorter image fully replaces the previous content. The call is
/// meant to be issued before the guest boots: it resets the virtio transport
/// state when the device has to grow (the access mode, read-only or writable,
/// is preserved). Use the raw `/dev/vmm/<id>/disk` view to inspect or patch
/// the image afterwards. Returns 0.
pub const SYS_VMM_LOAD_DISK: usize = 593;

/// Export a stopped world's snapshot (CPU, guest memory, devices).
///
/// `arg1` = VMM capability handle (read capability required),
/// `arg2` = user buffer pointer (`0` for a size query),
/// `arg3` = user buffer capacity in bytes.
///
/// With `arg2 == 0` or `arg3 == 0`, returns the exact encoded snapshot size
/// without copying. Otherwise copies the complete snapshot (at most
/// [`strat9_abi::vmm::VMM_SNAPSHOT_MAX_BYTES`]) and returns its byte length.
/// The world must be stopped (no active `RUN`); returns `Busy` otherwise and
/// `Range` when the buffer is too small. The format is the pure
/// `s9vm/snapshot` model (magic `S9VMSNAP`, version 1, FNV-1a checksum).
pub const SYS_VMM_SNAPSHOT_EXPORT: usize = 594;

/// Restore a world snapshot produced by [`SYS_VMM_SNAPSHOT_EXPORT`].
///
/// `arg1` = VMM capability handle (write capability required),
/// `arg2` = user pointer to the encoded snapshot,
/// `arg3` = length in bytes.
///
/// The target world must have the same vCPU APIC identifiers and mapped guest
/// memory ranges; vCPU registers, local APIC states, guest memory bytes,
/// world name/command line and device state (block disk, RNG generator,
/// balloon page set) are restored atomically after validation. Returns the
/// number of restored vCPUs, or `InvalidArgument` for a malformed/corrupted
/// stream or layout mismatch, `Busy` if the world is not stopped.
pub const SYS_VMM_SNAPSHOT_IMPORT: usize = 595;

/// Post an interrupt to a vCPU through APICv posted-interrupt delivery.
///
/// `arg1` = VCPU capability handle (write capability required),
/// `arg2` = interrupt vector (1..=254; 0 and 255 are rejected).
///
/// Sets the vector in the vCPU's posted-interrupt request register, runs the
/// posted-notification handler and forwards the result to the local APIC. The
/// value 1 is returned when a new vector was notified, 0 when it was already
/// pending or rejected.
pub const SYS_VMM_POST_INTERRUPT: usize = 596;

/// Query the APICv state of a vCPU.
///
/// `arg1` = VCPU capability handle (read capability required),
/// `arg2` = pointer to a [`strat9_abi::vmm::VmmApicvInfo`] filled by the
/// kernel (capability flags, notification vector, pending and delivered
/// counts). Returns 0.
pub const SYS_VMM_APICV_INFO: usize = 597;

/// Enable or disable identity IOMMU passthrough for one device of a world.
///
/// `arg1` = VMM capability handle (write capability required),
/// `arg2` = pointer to a [`strat9_abi::vmm::VmmIommuPassthrough`].
///
/// With `ENABLE` set, the device is detached from domain translation and its
/// device-visible addresses are identity-translated within the 48-bit range,
/// subject to `perms` (1..=7). With `ENABLE` clear the device leaves
/// passthrough mode. A device already bound to a domain cannot enter
/// passthrough (`EEXIST`); disabling a device that is not in passthrough
/// returns `ENOENT`. The world must be stopped. Returns 0.
pub const SYS_VMM_IOMMU_PASSTHROUGH: usize = 598;

/// Enable or disable opt-in hardware APICv for a vCPU.
///
/// `arg1` = VCPU capability handle (write capability required),
/// `arg2` = non-zero to enable, zero to disable.
///
/// When enabled on a VT-x host exposing APIC-register virtualization and
/// virtual-interrupt delivery (and posted interrupts when allowed), the next
/// VM configuration writes the virtual-APIC page and posted-interrupt
/// descriptor addresses and sets the corresponding secondary/pin controls.
/// Returns `NotSupported` when the host capabilities/allowed masks do not
/// permit APICv.
pub const SYS_VMM_SET_APICV_HW: usize = 599;

/// Fetch the guest display console state of a world.
///
/// `arg1` = VMM capability handle (read capability required),
/// `arg2` = pointer to a [`strat9_abi::vmm::VmmDisplayInfo`] filled by the
/// kernel (mode, format, flags, geometry, cursor, dirty rectangles).
///
/// Synchronizes the model from the guest VGA text buffer and BDA cursor
/// before filling the structure; the rectangles describe changes since the
/// previous `INFO`. v1 targets x86 16/32-bit BIOS guests (text mode first,
/// VBE pixels later); Windows/UEFI/OVMF are out of scope for v1. When the
/// guest framebuffer is not mapped the call succeeds with
/// `VMM_DISPLAY_MODE_OFF` and no rectangles. Returns 0.
pub const SYS_VMM_DISPLAY_INFO: usize = 605;

/// Read a rectangle of the guest display.
///
/// `arg1` = VMM capability handle (read capability required),
/// `arg2` = pointer to a [`strat9_abi::vmm::VmmDisplayReadRequest`],
/// `arg3` = output buffer pointer,
/// `arg4` = output buffer length in bytes (at most
/// [`strat9_abi::vmm::VMM_DISPLAY_MAX_READ`]).
///
/// Returns the number of bytes copied (bounded by `arg4` and the remaining
/// rectangle bytes). `request.seq` must match the latest `INFO` sequence,
/// otherwise the call fails with `EAGAIN` (`Busy` in the kernel) and the
/// caller refreshes `INFO`. `EINVAL` for an invalid ABI version, reserved
/// non-zero, or out-of-bounds rectangle/offset; `ENOENT` for an unknown
/// world.
pub const SYS_VMM_DISPLAY_READ: usize = 606;

/// Submit input events for a world's guest display.
///
/// `arg1` = VMM capability handle (write capability required),
/// `arg2` = display ABI version (`VMM_DISPLAY_ABI_VERSION`),
/// `arg3` = pointer to an array of [`strat9_abi::vmm::VmmDisplayInputEvent`],
/// `arg4` = event count (1..=64).
///
/// Events are queued in a bounded per-world queue for the device model to
/// consume (the guest-injection path is wired in a later phase). Pointer
/// motion events are coalesced/dropped when the queue is full; `RELEASE_ALL`
/// is accepted. Returns the number of events stored. `EINVAL` for a bad ABI
/// version, unknown kind, invalid flags, or a bad buffer.
pub const SYS_VMM_DISPLAY_INPUT: usize = 607;

/// Begin (or reset) a chunked world disk provisioning transaction.
///
/// `arg1` = VMM capability handle (write capability required),
/// `arg2` = total disk capacity in bytes: non-zero, a multiple of
/// [`strat9_abi::vmm::VMM_DISK_SECTOR_SIZE`], at most
/// [`strat9_abi::vmm::VMM_DISK_MAX_CHUNKED_BYTES`].
///
/// Resets the world block device to a zero-filled disk of exactly `arg2`
/// bytes (capacity `arg2`, unlike the grow-only `SYS_VMM_LOAD_DISK`), ready to
/// be filled by [`SYS_VMM_DISK_WRITE`]. The VM must be stopped; a running
/// world fails with `EBUSY`. Allocation is fallible (`ENOMEM`) and the old
/// disk is left intact when the call fails. Returns 0.
pub const SYS_VMM_DISK_BEGIN: usize = 608;

/// Write one bounded chunk into the world disk opened by `SYS_VMM_DISK_BEGIN`.
///
/// `arg1` = VMM capability handle (write capability required),
/// `arg2` = byte offset into the disk (must be a multiple of
/// [`strat9_abi::vmm::VMM_DISK_SECTOR_SIZE`]),
/// `arg3` = user pointer to the chunk bytes,
/// `arg4` = chunk length in bytes: non-zero, at most
/// [`strat9_abi::vmm::VMM_DISK_MAX_BYTES`] (16 MiB, the single-`UserSlice`
/// bound), and `offset + length` must fit inside the current disk capacity.
///
/// The VM must be stopped (`EBUSY` otherwise). Returns the number of bytes
/// written (`arg4`). `EINVAL` for a misaligned offset, empty/oversized chunk
/// or out-of-range span; `EFAULT` on an unreadable user buffer.
pub const SYS_VMM_DISK_WRITE: usize = 609;

/// Load a Linux `bzImage` (64-bit x86 boot protocol) into a world.
///
/// `arg1` = VMM capability handle (write capability required),
/// `arg2` = pointer to a [`strat9_abi::vmm::VmmLinuxRequest`],
/// `arg3` = pointer to a [`strat9_abi::vmm::VmmLinuxInfo`] filled by the
/// kernel.
///
/// The kernel parses and validates the image, plans a 128 MiB guest RAM
/// layout, maps the low boot objects, the `init_size` kernel window and the
/// optional 2 MiB-aligned initrd, copies the protected-mode kernel, builds
/// the zero page (`boot_params`) with its E820 map, the boot GDT, the command
/// line and the guest identity page tables. Everything is transactional: a
/// failure unmaps the ranges installed by the call and leaves the world
/// intact. The world must be stopped (`EBUSY` otherwise). The image is limited
/// to [`strat9_abi::vmm::VMM_LINUX_IMAGE_MAX`] (16 MiB), the command line to
/// [`strat9_abi::vmm::VMM_LINUX_CMDLINE_MAX`] and the initrd to
/// [`strat9_abi::vmm::VMM_LINUX_INITRD_MAX`] (16 MiB). Returns 0.
pub const SYS_VMM_LOAD_LINUX: usize = 616;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vmm_boot_handoff_numbers_are_stable() {
        assert_eq!(SYS_VMM_BOOT_PARAMS, 590);
        assert_eq!(SYS_VMM_LOAD_MODULE, 591);
        assert_eq!(SYS_VMM_SET_CMDLINE, 592);
        assert_eq!(SYS_VMM_LOAD_DISK, 593);
        assert_eq!(SYS_VMM_SNAPSHOT_EXPORT, 594);
        assert_eq!(SYS_VMM_SNAPSHOT_IMPORT, 595);
        assert_eq!(SYS_VMM_POST_INTERRUPT, 596);
        assert_eq!(SYS_VMM_APICV_INFO, 597);
        assert_eq!(SYS_VMM_IOMMU_PASSTHROUGH, 598);
        assert_eq!(SYS_VMM_SET_APICV_HW, 599);
        assert_eq!(SYS_VMM_DISPLAY_INFO, 605);
        assert_eq!(SYS_VMM_DISPLAY_READ, 606);
        assert_eq!(SYS_VMM_DISPLAY_INPUT, 607);
        assert_eq!(SYS_VMM_DISK_BEGIN, 608);
        assert_eq!(SYS_VMM_DISK_WRITE, 609);
        assert_eq!(SYS_VMM_LOAD_LINUX, 616);
    }

    #[test]
    fn vmm_migration_numbers_are_stable() {
        assert_eq!(SYS_VMM_MIG_OPEN, 617);
        assert_eq!(SYS_VMM_MIG_CTL, 618);
        assert_eq!(SYS_VMM_MIG_READ, 619);
        assert_eq!(SYS_VMM_MIG_WRITE, 620);
        assert_eq!(SYS_VMM_MIG_STATUS, 621);
    }
}
