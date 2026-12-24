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

//! IPC port syscall handlers.
//!
//! Provides capability-enforced wrappers around the low-level port IPC
//! primitives: create, send, recv, try_recv, call, reply, bind, unbind.

use super::error::SyscallError;
use crate::{
    capability::{get_capability_manager, CapId, CapPermissions, ResourceType},
    ipc::{
        message::IpcMessage,
        port::{self, PortId},
        reply,
    },
    memory::{UserSliceRead, UserSliceWrite},
    process::{current_task_clone, Pid},
    silo,
};

/// SYS_IPC_CREATE_PORT: create an IPC port bound to the current task.
pub fn sys_ipc_create_port(_flags: u64) -> Result<u64, SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;

    // P1 fix: enforce per-process IPC quota.
    task.process
        .ipc_quota
        .try_reserve(1)
        .map_err(|_| SyscallError::OutOfMemory)?;

    let port_id = port::create_port(task.id);
    let cap = get_capability_manager().create_capability(
        ResourceType::IpcPort,
        port_id.as_u64() as usize,
        // Owner may bind the port into the namespace (ipc_bind_port requires
        // grant). No execute; no revoke. Other ops only need read/write.
        CapPermissions {
            read: true,
            write: true,
            execute: false,
            grant: true,
            revoke: false,
        },
    );
    let cap_id = unsafe { (&*task.process.capabilities.get()).insert(cap) };
    Ok(cap_id.as_u64())
}

/// Resolve a send-capable port handle and build the message to deliver.
///
/// Shared by `SYS_IPC_SEND` and `SYS_IPC_TRY_SEND` so both apply the identical
/// capability checks and badge injection.
fn prepare_send(
    port_handle: u64,
    msg_ptr: u64,
) -> Result<(alloc::sync::Arc<port::Port>, IpcMessage), SyscallError> {
    silo::enforce_cap_for_current_task(port_handle)?;
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    let caps = unsafe { &*task.process.capabilities.get() };
    let required = CapPermissions {
        read: false,
        write: true,
        execute: false,
        grant: false,
        revoke: false,
    };
    let cap = caps
        .get_with_permissions(CapId::from_raw(port_handle), required)
        .ok_or(SyscallError::PermissionDenied)?;
    if cap.resource_type != ResourceType::IpcPort {
        return Err(SyscallError::BadHandle);
    }

    const MSG_SIZE: usize = core::mem::size_of::<IpcMessage>();
    let user = UserSliceRead::new(msg_ptr, MSG_SIZE)?;
    let mut buf = [0u8; MSG_SIZE];
    if user.copy_to(&mut buf) != MSG_SIZE {
        return Err(SyscallError::Fault);
    }
    let mut msg = crate::ipc::message::ipc_message_from_raw(&buf);

    // The sender identity is the TaskId, not the capability badge: the reply
    // routing (`SYS_IPC_REPLY`) and the capability transfer on receive both
    // resolve `msg.sender` as a TaskId, and a badge is not an identity
    // (values can collide between tasks and a delegated capability can carry
    // a custom badge).
    msg.sender = task.id.as_u64();

    let port_id = PortId::from_u64(cap.resource as u64);
    let port_obj = port::get_port(port_id).ok_or(SyscallError::BadHandle)?;
    Ok((port_obj, msg))
}

/// SYS_IPC_SEND: send one IPC message to a port.
pub fn sys_ipc_send(port_handle: u64, msg_ptr: u64) -> Result<u64, SyscallError> {
    sys_ipc_send_timeout(port_handle, msg_ptr, 0)
}

/// SYS_IPC_SEND_TIMEOUT: send with a bounded wait for queue space.
///
/// `timeout_ns == 0` waits forever; otherwise the send fails with
/// `ETIMEDOUT` if the port's queue stays full past the deadline.
pub fn sys_ipc_send_timeout(
    port_handle: u64,
    msg_ptr: u64,
    timeout_ns: u64,
) -> Result<u64, SyscallError> {
    let (port_obj, msg) = prepare_send(port_handle, msg_ptr)?;

    // `msg.flags` is user protocol data only. It is deliberately not used to
    // carry a security label: the field otherwise acquires three incompatible
    // meanings (user flags, capability handle, label), which caused ordinary
    // sends to be interpreted as capability transfers on receive.
    let deadline = crate::sync::deadline_after_ns(timeout_ns);
    if crate::trace::enabled(crate::trace::category::IPC_SEND) {
        if let Some(task) = current_task_clone() {
            crate::trace::record(
                crate::trace::category::IPC_SEND,
                crate::trace::TraceKind::IpcSend,
                0,
                crate::trace::TraceTaskCtx::from_task(task.as_ref()),
                0,
                port_obj.id.as_u64(),
                task.id.as_u64(),
                timeout_ns,
            );
        }
    }
    port_obj
        .send_deadline(msg, deadline)
        .map_err(SyscallError::from)?;
    Ok(0)
}

/// SYS_IPC_TRY_SEND: send one IPC message to a port without blocking.
///
/// Returns `EAGAIN` (`SyscallError::Again`) when the port queue is full; the
/// 16-slot capacity is unchanged.
pub fn sys_ipc_try_send(port_handle: u64, msg_ptr: u64) -> Result<u64, SyscallError> {
    let (port_obj, msg) = prepare_send(port_handle, msg_ptr)?;
    // `From<IpcError>` maps `WouldBlock` to `SyscallError::Again`.
    port_obj.try_send(msg).map_err(SyscallError::from)?;
    Ok(0)
}

/// SYS_IPC_RECV: block until a message is received from a port.
pub fn sys_ipc_recv(port_handle: u64, msg_ptr: u64) -> Result<u64, SyscallError> {
    sys_ipc_recv_timeout(port_handle, msg_ptr, 0)
}

/// SYS_IPC_RECV_TIMEOUT: receive with a bounded wait.
///
/// `timeout_ns == 0` waits forever; otherwise returns `ETIMEDOUT` once the
/// deadline passes. A timeout is reported separately from a destroyed port
/// (`EPIPE`), so a server can distinguish "no request yet" from "server gone".
pub fn sys_ipc_recv_timeout(
    port_handle: u64,
    msg_ptr: u64,
    timeout_ns: u64,
) -> Result<u64, SyscallError> {
    silo::enforce_cap_for_current_task(port_handle)?;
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
        .get_with_permissions(CapId::from_raw(port_handle), required)
        .ok_or(SyscallError::PermissionDenied)?;
    if cap.resource_type != ResourceType::IpcPort {
        return Err(SyscallError::BadHandle);
    }

    // P0 fix: validate user buffer BEFORE consuming the message.
    const MSG_SIZE: usize = core::mem::size_of::<IpcMessage>();
    let user = UserSliceWrite::new(msg_ptr, MSG_SIZE)?;

    let port_id = PortId::from_u64(cap.resource as u64);
    let port_obj = port::get_port(port_id).ok_or(SyscallError::BadHandle)?;
    if crate::trace::enabled(crate::trace::category::IPC_RECV) {
        crate::trace::record(
            crate::trace::category::IPC_RECV,
            crate::trace::TraceKind::IpcRecv,
            0,
            crate::trace::TraceTaskCtx::from_task(task.as_ref()),
            0,
            port_id.as_u64(),
            task.id.as_u64(),
            timeout_ns,
        );
    }
    let mut msg = port_obj
        .recv_deadline(crate::sync::deadline_after_ns(timeout_ns))
        .map_err(SyscallError::from)?;

    // Handle transfer (optional): msg.flags contains a handle in the sender table.
    if msg.flags != 0 {
        let sender_id = crate::process::TaskId::from_u64(msg.sender);
        let sender = crate::process::get_task_by_id(sender_id).ok_or(SyscallError::BadHandle)?;
        let sender_caps = unsafe { &*sender.process.capabilities.get() };
        let dup = sender_caps
            .duplicate(CapId::from_raw(msg.flags as u64))
            .ok_or(SyscallError::PermissionDenied)?;
        // Only a capability the sender is allowed to hand over may cross the
        // boundary: `flags` is otherwise ordinary user data, so without this
        // check a sender could move any of its handles by accident.
        if !dup.permissions.grant {
            return Err(SyscallError::PermissionDenied);
        }

        let receiver = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
        let receiver_caps = unsafe { &*receiver.process.capabilities.get() };
        let new_id = super::dispatcher::insert_capability_with_retention(receiver_caps, dup)?;
        if new_id.as_u64() > u32::MAX as u64 {
            return Err(SyscallError::InvalidArgument);
        }
        msg.flags = new_id.as_u64() as u32;
    }

    let mut buf = [0u8; MSG_SIZE];
    crate::ipc::message::ipc_message_to_raw(&msg, &mut buf);
    if user.copy_from(&buf) != MSG_SIZE {
        return Err(SyscallError::Fault);
    }
    Ok(0)
}

/// SYS_IPC_TRY_RECV: non-blocking receive from a port.
pub fn sys_ipc_try_recv(port_handle: u64, msg_ptr: u64) -> Result<u64, SyscallError> {
    silo::enforce_cap_for_current_task(port_handle)?;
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
        .get_with_permissions(CapId::from_raw(port_handle), required)
        .ok_or(SyscallError::PermissionDenied)?;
    if cap.resource_type != ResourceType::IpcPort {
        return Err(SyscallError::BadHandle);
    }

    // P0 fix: validate user buffer BEFORE consuming the message.
    const MSG_SIZE: usize = core::mem::size_of::<IpcMessage>();
    let user = UserSliceWrite::new(msg_ptr, MSG_SIZE)?;

    let port_id = PortId::from_u64(cap.resource as u64);
    let port_obj = port::get_port(port_id).ok_or(SyscallError::BadHandle)?;
    let msg_opt = port_obj.try_recv().map_err(SyscallError::from)?;

    let mut msg = match msg_opt {
        Some(m) => m,
        None => return Err(SyscallError::Again),
    };

    // Handle transfer (optional).
    if msg.flags != 0 {
        let sender_id = crate::process::TaskId::from_u64(msg.sender);
        let sender = crate::process::get_task_by_id(sender_id).ok_or(SyscallError::BadHandle)?;
        let sender_caps = unsafe { &*sender.process.capabilities.get() };
        let dup = sender_caps
            .duplicate(CapId::from_raw(msg.flags as u64))
            .ok_or(SyscallError::PermissionDenied)?;
        // Only a capability the sender is allowed to hand over may cross the
        // boundary: `flags` is otherwise ordinary user data, so without this
        // check a sender could move any of its handles by accident.
        if !dup.permissions.grant {
            return Err(SyscallError::PermissionDenied);
        }

        let receiver = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
        let receiver_caps = unsafe { &*receiver.process.capabilities.get() };
        let new_id = super::dispatcher::insert_capability_with_retention(receiver_caps, dup)?;
        if new_id.as_u64() > u32::MAX as u64 {
            return Err(SyscallError::InvalidArgument);
        }
        msg.flags = new_id.as_u64() as u32;
    }

    let mut buf = [0u8; MSG_SIZE];
    crate::ipc::message::ipc_message_to_raw(&msg, &mut buf);
    if user.copy_from(&buf) != MSG_SIZE {
        return Err(SyscallError::Fault);
    }
    Ok(0)
}

/// SYS_IPC_CONNECT: open a port by namespace path, returns a capability handle.
pub fn sys_ipc_connect(path_ptr: u64, path_len: u64) -> Result<u64, SyscallError> {
    if path_ptr == 0 || path_len == 0 {
        return Err(SyscallError::Fault);
    }
    const MAX_PATH_LEN: usize = 4096;
    if path_len as usize > MAX_PATH_LEN {
        return Err(SyscallError::InvalidArgument);
    }
    let user = UserSliceRead::new(path_ptr, path_len as usize)?;
    let bytes = user.read_to_vec()?;
    let path = core::str::from_utf8(&bytes).map_err(SyscallError::from)?;

    silo::grant::check_current_task_path(path, false)?;
    let (port_raw, _remaining) = crate::namespace::resolve(path).ok_or(SyscallError::NotFound)?;
    let port_id = PortId::from_u64(port_raw);
    if port::get_port(port_id).is_none() {
        return Err(SyscallError::BadHandle);
    }

    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    let cap = get_capability_manager().create_capability(
        ResourceType::IpcPort,
        port_raw as usize,
        CapPermissions {
            read: true,
            write: true,
            execute: false,
            grant: false,
            revoke: false,
        },
    );
    let cap_id = unsafe { (&*task.process.capabilities.get()).insert(cap) };
    Ok(cap_id.as_u64())
}

/// SYS_IPC_CALL: synchronous RPC : send + block until reply arrives.
pub fn sys_ipc_call(port_handle: u64, msg_ptr: u64) -> Result<u64, SyscallError> {
    ipc_call_impl(port_handle, msg_ptr, None)
}

/// SYS_IPC_CALL_TIMEOUT: synchronous RPC with one end-to-end deadline.
///
/// The same deadline bounds the blocking send and the wait for the reply.
/// On timeout the reply slot is closed (a late server reply then fails with
/// `EPIPE`) and `ETIMEDOUT` is returned.
pub fn sys_ipc_call_timeout(
    port_handle: u64,
    msg_ptr: u64,
    timeout_ns: u64,
) -> Result<u64, SyscallError> {
    ipc_call_impl(
        port_handle,
        msg_ptr,
        crate::sync::deadline_after_ns(timeout_ns),
    )
}

fn ipc_call_impl(
    port_handle: u64,
    msg_ptr: u64,
    deadline: Option<u64>,
) -> Result<u64, SyscallError> {
    silo::enforce_cap_for_current_task(port_handle)?;
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    let caps = unsafe { &*task.process.capabilities.get() };
    let required = CapPermissions {
        read: false,
        write: true,
        execute: false,
        grant: false,
        revoke: false,
    };
    let cap = caps
        .get_with_permissions(CapId::from_raw(port_handle), required)
        .ok_or(SyscallError::PermissionDenied)?;
    if cap.resource_type != ResourceType::IpcPort {
        return Err(SyscallError::BadHandle);
    }

    const MSG_SIZE: usize = core::mem::size_of::<IpcMessage>();

    // P0 fix: validate reply buffer BEFORE sending the request and blocking.
    let reply_user = UserSliceWrite::new(msg_ptr, MSG_SIZE)?;

    let user = UserSliceRead::new(msg_ptr, MSG_SIZE)?;
    let mut buf = [0u8; MSG_SIZE];
    if user.copy_to(&mut buf) != MSG_SIZE {
        return Err(SyscallError::Fault);
    }
    let mut msg = crate::ipc::message::ipc_message_from_raw(&buf);
    // See `prepare_send`: the sender identity used by the reply path is the
    // TaskId.
    msg.sender = task.id.as_u64();
    if msg.flags != 0 {
        let transfer_required = CapPermissions {
            read: false,
            write: false,
            execute: false,
            grant: true,
            revoke: false,
        };
        if caps
            .get_with_permissions(CapId::from_raw(msg.flags as u64), transfer_required)
            .is_none()
        {
            return Err(SyscallError::PermissionDenied);
        }
    }

    let port_id = PortId::from_u64(cap.resource as u64);
    let port_obj = port::get_port(port_id).ok_or(SyscallError::BadHandle)?;
    let port_owner = port_obj.owner;
    if crate::trace::enabled(crate::trace::category::IPC_CALL) {
        crate::trace::record(
            crate::trace::category::IPC_CALL,
            crate::trace::TraceKind::IpcCall,
            0,
            crate::trace::TraceTaskCtx::from_task(task.as_ref()),
            0,
            port_id.as_u64(),
            task.id.as_u64(),
            port_owner.as_u64(),
        );
    }
    // Register the reply slot *before* the request can be observed by the
    // server: a server that answers immediately (another CPU) must find a
    // slot, otherwise its reply is rejected and the caller blocks forever.
    reply::register_sync_call(task.id, port_owner).map_err(|_| SyscallError::Busy)?;
    if let Err(error) = port_obj.send_deadline(msg, deadline) {
        reply::cancel_reply(task.id);
        return Err(SyscallError::from(error));
    }

    let reply_msg = match reply::wait_for_reply_until(task.id, port_owner, deadline) {
        Some(msg) => msg,
        None => return Err(SyscallError::TimedOut),
    };
    let mut out_buf = [0u8; MSG_SIZE];
    crate::ipc::message::ipc_message_to_raw(&reply_msg, &mut out_buf);
    if reply_user.copy_from(&out_buf) != MSG_SIZE {
        return Err(SyscallError::Fault);
    }
    Ok(0)
}

/// SYS_IPC_REPLY: send a reply to a caller that used SYS_IPC_CALL.
pub fn sys_ipc_reply(msg_ptr: u64) -> Result<u64, SyscallError> {
    if msg_ptr == 0 {
        return Err(SyscallError::Fault);
    }
    const MSG_SIZE: usize = core::mem::size_of::<IpcMessage>();
    let user = UserSliceRead::new(msg_ptr, MSG_SIZE)?;
    let mut buf = [0u8; MSG_SIZE];
    if user.copy_to(&mut buf) != MSG_SIZE {
        return Err(SyscallError::Fault);
    }
    let msg = crate::ipc::message::ipc_message_from_raw(&buf);

    let target = crate::process::TaskId::from_u64(msg.sender);
    let responder = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    let mut msg = msg;

    // P1 fix: authorization BEFORE handle transfer.
    // Check that the responder is actually the server the caller is waiting on.
    match reply::check_authorization(responder.id, target) {
        Ok(()) => {}
        Err(reply::DeliverError::NoPendingCall) => return Err(SyscallError::Pipe),
        Err(reply::DeliverError::NotResponder) => return Err(SyscallError::PermissionDenied),
    }

    // Handle transfer (only after authorization succeeds).
    if msg.flags != 0 {
        let sender = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
        let sender_caps = unsafe { &*sender.process.capabilities.get() };
        let dup = sender_caps
            .duplicate(CapId::from_raw(msg.flags as u64))
            .ok_or(SyscallError::PermissionDenied)?;
        // Only a capability the sender is allowed to hand over may cross the
        // boundary: `flags` is otherwise ordinary user data, so without this
        // check a sender could move any of its handles by accident.
        if !dup.permissions.grant {
            return Err(SyscallError::PermissionDenied);
        }

        let receiver = crate::process::get_task_by_id(target).ok_or(SyscallError::BadHandle)?;
        let receiver_caps = unsafe { &*receiver.process.capabilities.get() };
        let new_id = super::dispatcher::insert_capability_with_retention(receiver_caps, dup)?;
        if new_id.as_u64() > u32::MAX as u64 {
            return Err(SyscallError::InvalidArgument);
        }
        msg.flags = new_id.as_u64() as u32;
    }

    reply::deliver_reply(responder.id, target, msg).map_err(|e| match e {
        reply::DeliverError::NoPendingCall => SyscallError::Pipe,
        reply::DeliverError::NotResponder => SyscallError::PermissionDenied,
    })?;
    Ok(0)
}

/// SYS_IPC_BIND_PORT: register a port under a namespace path.
pub fn sys_ipc_bind_port(
    port_handle: u64,
    path_ptr: u64,
    path_len: u64,
) -> Result<u64, SyscallError> {
    silo::enforce_registry_bind_for_current_task()?;
    silo::enforce_cap_for_current_task(port_handle)?;
    if path_ptr == 0 || path_len == 0 {
        return Err(SyscallError::Fault);
    }
    const MAX_PATH_LEN: usize = 4096;
    if path_len as usize > MAX_PATH_LEN {
        return Err(SyscallError::InvalidArgument);
    }
    let user = UserSliceRead::new(path_ptr, path_len as usize)?;
    let bytes = user.read_to_vec()?;
    let path = core::str::from_utf8(&bytes).map_err(SyscallError::from)?;

    silo::grant::check_current_task_path(path, true)?;
    if path == "/net" && crate::silo::current_net_namespace_key() != 0 {
        return Err(SyscallError::PermissionDenied);
    }

    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    let caps = unsafe { &*task.process.capabilities.get() };
    let cap = caps
        .get_with_permissions(
            CapId::from_raw(port_handle),
            CapPermissions {
                read: true,
                write: true,
                execute: false,
                grant: true,
                revoke: false,
            },
        )
        .ok_or(SyscallError::PermissionDenied)?;
    if cap.resource_type != ResourceType::IpcPort {
        return Err(SyscallError::BadHandle);
    }

    let scheme = alloc::sync::Arc::new(crate::vfs::IpcScheme::new(PortId::from_u64(
        cap.resource as u64,
    )));
    // Binder identity: the tgid that owns this binding.
    let owner = task.tgid;
    let ns_owner = crate::namespace::owner_of(path);
    let mount_owner = crate::vfs::owner_of(path);
    // A live foreign owner keeps the path; the current task or a dead owner
    // may be replaced (hot restart of a crashed client).
    let live_foreign =
        |o: &Option<Pid>| matches!(o, Some(o) if *o != owner && crate::process::tgid_is_alive(*o));
    let takeover = [ns_owner, mount_owner.flatten()]
        .iter()
        .flatten()
        .any(|o| *o == owner || !crate::process::tgid_is_alive(*o));
    // Hot-restart: a strate may take over its own namespace entry.  Other
    // paths keep the "no duplicate mount" rule so a random silo cannot
    // hijack an arbitrary service.
    let special = path == "/net" || path.starts_with("/srv/strate-");
    if !special && [ns_owner, mount_owner.flatten()].iter().any(live_foreign) {
        return Err(SyscallError::AlreadyExists);
    }
    if special || takeover {
        crate::vfs::mount_replace(path, scheme, Some(owner))?;
        let _ = crate::namespace::unbind(path);
    } else {
        crate::vfs::mount(path, scheme, Some(owner))?;
    }
    crate::namespace::bind(path, cap.resource as u64, owner)?;
    let _ = silo::set_current_silo_label_from_path(path);

    // Bootstrap convenience: if a privileged userspace server binds root `/`
    // or a strate mountpoint, queue a bootstrap message.
    let should_bootstrap = path == "/" || path.starts_with("/srv/strate-fs-");
    if should_bootstrap {
        let mut seeded_handle: u32 = 0;
        if let Some(device) = crate::hardware::storage::virtio_block::get_device() {
            let volume_resource = device as *const _ as usize;
            let volume_perms = CapPermissions {
                read: true,
                write: true,
                execute: false,
                grant: true,
                revoke: true,
            };
            let volume_cap = get_capability_manager().create_capability(
                ResourceType::Volume,
                volume_resource,
                volume_perms,
            );
            let task_caps = unsafe { &*task.process.capabilities.get() };
            let id = task_caps.insert(volume_cap);
            let _ = silo::register_current_task_granted_resource(
                ResourceType::Volume,
                volume_resource,
                volume_perms,
            );
            if id.as_u64() <= u32::MAX as u64 {
                seeded_handle = id.as_u64() as u32;
            }
            log::info!(
                "ipc_bind_port('/'): seeded volume capability handle={} for task {:?}",
                id.as_u64(),
                task.id
            );
        }

        // Send a bootstrap message to the just-bound filesystem server.
        const BOOTSTRAP_MSG_TYPE: u32 = 0x10;
        let mut boot_msg = IpcMessage::new(BOOTSTRAP_MSG_TYPE);
        boot_msg.sender = task.id.as_u64();
        boot_msg.flags = seeded_handle;
        let label_owned = silo::current_task_silo_label().unwrap_or_else(|| {
            if path == "/" {
                alloc::string::String::from("root")
            } else {
                alloc::string::String::from(
                    path.rsplit('/')
                        .find(|part| !part.is_empty())
                        .unwrap_or("default"),
                )
            }
        });
        let label_bytes = label_owned.as_bytes();
        let max_len = boot_msg.payload.len().saturating_sub(1);
        let copy_len = core::cmp::min(label_bytes.len(), max_len);
        boot_msg.payload[0] = copy_len as u8;
        if copy_len > 0 {
            boot_msg.payload[1..1 + copy_len].copy_from_slice(&label_bytes[..copy_len]);
        }

        let port_id = PortId::from_u64(cap.resource as u64);
        if let Some(p) = port::get_port(port_id) {
            if p.send(boot_msg).is_ok() {
                log::info!(
                    "ipc_bind_port('{}'): queued bootstrap message (handle={}, label={})",
                    path,
                    seeded_handle,
                    label_owned
                );
            } else {
                log::warn!(
                    "ipc_bind_port('{}'): failed to queue bootstrap message",
                    path
                );
            }
        } else {
            log::warn!(
                "ipc_bind_port('{}'): bound port disappeared before bootstrap",
                path
            );
        }
    }
    Ok(0)
}

/// SYS_IPC_UNBIND_PORT: remove a namespace binding.
///
/// Allowed for the binder (same task tgid) or a silo admin; a live foreign
/// owner is refused. Absent paths are a no-op so an at-exit cleanup or a
/// retrying client stays idempotent.
pub fn sys_ipc_unbind_port(path_ptr: u64, path_len: u64) -> Result<u64, SyscallError> {
    if path_ptr == 0 || path_len == 0 {
        return Err(SyscallError::Fault);
    }
    const MAX_PATH_LEN: usize = 4096;
    if path_len as usize > MAX_PATH_LEN {
        return Err(SyscallError::InvalidArgument);
    }
    let user = UserSliceRead::new(path_ptr, path_len as usize)?;
    let bytes = user.read_to_vec()?;
    let path = core::str::from_utf8(&bytes).map_err(SyscallError::from)?;

    let admin = silo::require_silo_admin().is_ok();
    let caller = current_task_clone().map(|task| task.tgid);
    let ns_owner = crate::namespace::owner_of(path);
    let mount_owner = crate::vfs::owner_of(path);
    if ns_owner.is_none() && mount_owner.is_none() {
        return Ok(0);
    }
    let recorded = ns_owner.or(mount_owner.flatten());
    let permitted = admin
        || match (recorded, caller) {
            (Some(owner), Some(caller)) if owner == caller => true,
            // Reclaim a binding whose owner died (crashed server/client).
            (Some(owner), _) => !crate::process::tgid_is_alive(owner),
            // Kernel/untracked mount: admin only.
            (None, _) => false,
        };
    if !permitted {
        return Err(SyscallError::PermissionDenied);
    }
    let _ = crate::namespace::unbind(path);
    let _ = crate::vfs::unmount(path);
    Ok(0)
}
