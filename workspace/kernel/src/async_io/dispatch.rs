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

//! SQE dispatch : routes submitted SQEs to the appropriate backend.
//!
//! Called from `SYS_ASYNC_ENTER` when `to_submit > 0`.  Walks the
//! submission queue and dispatches each SQE by opcode.

use crate::{
    ipc::message::{ipc_message_from_raw, ipc_message_to_raw, IpcMessage},
    memory::{UserSliceRead, UserSliceWrite},
    vfs::scheme::AsyncSubmitResult,
};

use super::{
    complete::{inc_in_flight_for_ring, push_completion_for_ring},
    ops::{AsyncOp, MAX_IN_FLIGHT},
    ring::find_ring,
};

enum DispatchOutcome {
    CompletedInline,
    InFlight,
}

// Errno constants (no libc dependency)
const EBADF: i32 = -9;
const EFAULT: i32 = -14;
const EINVAL: i32 = -22;
const EIO: i32 = -5;
const ENOMSG: i32 = -42;
const IPC_MSG_SIZE: usize = core::mem::size_of::<IpcMessage>();

/// Process up to `count` pending SQEs from the given ring.
///
/// Returns the number of SQEs successfully processed.
pub fn drain_submissions(ring_id: u64, count: u32) -> u32 {
    let Some(ring) = find_ring(ring_id) else {
        return 0;
    };
    if ring.destroyed.load(core::sync::atomic::Ordering::Acquire) != 0 {
        return 0;
    }

    let head = ring.sq_head();
    let tail = ring.sq_tail();
    // Trust only the kernel-owned ring geometry. The shared `mask`/`entries`
    // words are user-writable and must never size an index.
    let available = tail
        .wrapping_sub(head)
        .min(count)
        .min(ring.entries);
    if available == 0 {
        return 0;
    }

    let mut processed = 0u32;
    for i in 0..available {
        // Bound outstanding work + queued completions so a ring owner that
        // never drains its CQ cannot grow the kernel backlog without bound.
        let outstanding = ring.in_flight.load(core::sync::atomic::Ordering::Relaxed) as usize
            + ring.completion_backlog.lock().len();
        if outstanding >= MAX_IN_FLIGHT {
            break;
        }

        let idx = head.wrapping_add(i) & ring.mask();
        let sqe = unsafe { &*ring.sqe_at(idx) };
        match dispatch_one(sqe, &ring) {
            Err(e) => {
                push_completion_for_ring(&ring, sqe.user_data, e, 0);
            }
            Ok(DispatchOutcome::CompletedInline) => {}
            Ok(DispatchOutcome::InFlight) => {
                inc_in_flight_for_ring(&ring);
            }
        }
        processed += 1;
    }

    if processed > 0 {
        ring.sq_advance_head(processed);
    }
    processed
}

/// Dispatch a single SQE by opcode.
fn dispatch_one(
    sqe: &super::ops::AsyncSqe,
    ring: &super::ring::Ring,
) -> Result<DispatchOutcome, i32> {
    let ring_id = ring.id;
    match sqe.opcode {
        // Nop : immediate success
        op if op == AsyncOp::Nop as u8 => {
            push_completion_for_ring(ring, sqe.user_data, 0, 0);
            Ok(DispatchOutcome::CompletedInline)
        }

        // VFS reads : resolve fd and submit through AsyncScheme.
        op if op == AsyncOp::Read as u8 => {
            let fd = sqe.fd as u32;
            let buf_vaddr = sqe.addr;
            let len = sqe.len as usize;

            // Resolve fd => (scheme, file_id)  (VFS pattern)
            let task = crate::process::current_task_clone().ok_or(EIO)?;
            let file = task.process.fd_table.lock().get(fd).map_err(|_| EBADF)?;
            let file_id = file.file_id();
            let scheme_ref: &dyn crate::vfs::scheme::Scheme = &**file.scheme();

            match scheme_ref.async_read(file_id, sqe.off, buf_vaddr, len, ring_id, sqe.user_data) {
                Ok(AsyncSubmitResult::Completed(n)) => {
                    push_completion_for_ring(ring, sqe.user_data, n, 0);
                    Ok(DispatchOutcome::CompletedInline)
                }
                Ok(AsyncSubmitResult::InFlight) => Ok(DispatchOutcome::InFlight),
                Err(err) => Err(err as i32),
            }
        }

        // VFS writes : resolve fd and submit through AsyncScheme.
        op if op == AsyncOp::Write as u8 => {
            let fd = sqe.fd as u32;
            let buf_vaddr = sqe.addr;
            let len = sqe.len as usize;

            let task = crate::process::current_task_clone().ok_or(EIO)?;
            let file = task.process.fd_table.lock().get(fd).map_err(|_| EBADF)?;
            let file_id = file.file_id();
            let scheme_ref: &dyn crate::vfs::scheme::Scheme = &**file.scheme();

            match scheme_ref.async_write(file_id, sqe.off, buf_vaddr, len, ring_id, sqe.user_data) {
                Ok(AsyncSubmitResult::Completed(n)) => {
                    push_completion_for_ring(ring, sqe.user_data, n, 0);
                    Ok(DispatchOutcome::CompletedInline)
                }
                Ok(AsyncSubmitResult::InFlight) => Ok(DispatchOutcome::InFlight),
                Err(err) => Err(err as i32),
            }
        }

        // IPC send : try_send message to port, push CQE with result
        op if op == AsyncOp::IpcSend as u8 => {
            let port_id = crate::ipc::PortId::from_u64(sqe.fd as u64);
            let Some(port) = crate::ipc::port::get_port(port_id) else {
                push_completion_for_ring(ring, sqe.user_data, EBADF, 0);
                return Ok(DispatchOutcome::CompletedInline);
            };
            let user_msg = UserSliceRead::new(sqe.addr, core::mem::size_of::<IpcMessage>())
                .map_err(|_| EFAULT)?;
            let mut raw = [0u8; IPC_MSG_SIZE];
            user_msg.copy_to(&mut raw);
            let msg = ipc_message_from_raw(&raw);
            let res_code = match port.try_send(msg) {
                Ok(()) => 0,
                Err(_) => ENOMSG,
            };
            push_completion_for_ring(ring, sqe.user_data, res_code, 0);
            Ok(DispatchOutcome::CompletedInline)
        }

        // IPC recv : try_recv message from port, copy to buffer, push CQE
        op if op == AsyncOp::IpcRecv as u8 => {
            let port_id = crate::ipc::PortId::from_u64(sqe.fd as u64);
            let Some(port) = crate::ipc::port::get_port(port_id) else {
                push_completion_for_ring(ring, sqe.user_data, EBADF, 0);
                return Ok(DispatchOutcome::CompletedInline);
            };
            match port.try_recv() {
                Ok(Some(msg)) => {
                    let user_msg =
                        UserSliceWrite::new(sqe.addr, core::mem::size_of::<IpcMessage>())
                            .map_err(|_| EFAULT)?;
                    let mut raw = [0u8; IPC_MSG_SIZE];
                    ipc_message_to_raw(&msg, &mut raw);
                    user_msg.copy_from(&raw);
                    push_completion_for_ring(ring, sqe.user_data, IPC_MSG_SIZE as i32, 0);
                    Ok(DispatchOutcome::CompletedInline)
                }
                Ok(None) => {
                    push_completion_for_ring(ring, sqe.user_data, ENOMSG, 0);
                    Ok(DispatchOutcome::CompletedInline)
                }
                Err(_) => {
                    push_completion_for_ring(ring, sqe.user_data, EBADF, 0);
                    Ok(DispatchOutcome::CompletedInline)
                }
            }
        }

        // IPC call : send message + register async reply via ring CQE.
        //
        //   sqe.fd        = port handle (cap id)
        //   sqe.addr      = pointer to IpcMessage (request in, reply overwrites)
        //   sqe.user_data = correlation token (echoed in CQE on reply)
        //
        op if op == AsyncOp::IpcCall as u8 => {
            let port_id = crate::ipc::PortId::from_u64(sqe.fd as u64);
            let Some(port) = crate::ipc::port::get_port(port_id) else {
                push_completion_for_ring(ring, sqe.user_data, EBADF, 0);
                return Ok(DispatchOutcome::CompletedInline);
            };

            // Read the outgoing message from userspace.
            let user_msg = UserSliceRead::new(sqe.addr, core::mem::size_of::<IpcMessage>())
                .map_err(|_| EFAULT)?;
            let mut raw = [0u8; IPC_MSG_SIZE];
            user_msg.copy_to(&mut raw);
            let mut msg = ipc_message_from_raw(&raw);

            let task = crate::process::current_task_clone().ok_or(EIO)?;
            msg.sender = task.id.as_u64();

            // Register the reply slot before sending: a fast server reply
            // must find it, otherwise the call is never completed.
            if crate::ipc::reply::register_ring_call(
                task.id,
                port.owner,
                ring_id,
                sqe.user_data,
                sqe.addr,
            )
            .is_err()
            {
                push_completion_for_ring(ring, sqe.user_data, ENOMSG, 0);
                return Ok(DispatchOutcome::CompletedInline);
            }
            if port.try_send(msg).is_err() {
                crate::ipc::reply::cancel_reply(task.id);
                push_completion_for_ring(ring, sqe.user_data, ENOMSG, 0);
                return Ok(DispatchOutcome::CompletedInline);
            }

            Ok(DispatchOutcome::InFlight)
        }

        // IPC ABI v2 (13–17): endpoint send/call/recv/reply, notification wait.
        //   sqe.off  = handle, sqe.addr = MsgBuf / MsgCall / *u64,
        //   sqe.len  = descriptor size (versions it).
        // Runs in the ring owner's context (SYS_ASYNC_ENTER is owner-only).
        op @ 13..=17 => {
            let task = crate::process::current_task_clone().ok_or(EIO)?;
            match crate::ipc::v2::async_ops::submit(
                &task.process,
                ring_id,
                op,
                sqe.off,
                sqe.addr,
                sqe.len,
                sqe.user_data,
            )? {
                crate::ipc::v2::async_ops::Submitted::Completed => {
                    Ok(DispatchOutcome::CompletedInline)
                }
                crate::ipc::v2::async_ops::Submitted::InFlight => Ok(DispatchOutcome::InFlight),
            }
        }

        // Storage read : submit async AHCI/NVMe read, CQE arrives via the IRQ
        op if op == AsyncOp::StorageRead as u8 => {
            let port_idx = sqe.fd as u8;
            let lba = sqe.off;
            let byte_count = sqe.len;
            let user_buf_vaddr = sqe.addr;

            match crate::hardware::storage::ahci::submit_async_storage_op(
                port_idx,
                lba,
                byte_count,
                user_buf_vaddr,
                false, // read
                ring_id,
                sqe.user_data,
            ) {
                Ok(()) => Ok(DispatchOutcome::InFlight), // in-flight; CQE comes from IRQ handler
                Err(_) => {
                    push_completion_for_ring(ring, sqe.user_data, EIO, 0);
                    Ok(DispatchOutcome::CompletedInline)
                }
            }
        }

        // Storage write : submit async AHCI/NVMe write, CQE arrives via IRQ
        op if op == AsyncOp::StorageWrite as u8 => {
            let port_idx = sqe.fd as u8;
            let lba = sqe.off;
            let byte_count = sqe.len;
            let user_buf_vaddr = sqe.addr;

            match crate::hardware::storage::ahci::submit_async_storage_op(
                port_idx,
                lba,
                byte_count,
                user_buf_vaddr,
                true, // write
                ring_id,
                sqe.user_data,
            ) {
                Ok(()) => Ok(DispatchOutcome::InFlight), // in-flight; CQE comes from IRQ handler
                Err(_) => {
                    push_completion_for_ring(ring, sqe.user_data, EIO, 0);
                    Ok(DispatchOutcome::CompletedInline)
                }
            }
        }

        // Cancel a parked operation by target token (`addr`), io_uring convention.
        op if op == AsyncOp::Cancel as u8 => {
            let res = match crate::ipc::v2::async_ops::cancel(ring_id, sqe.addr) {
                Ok(()) => 0,
                Err(error) => error as i64 as i32,
            };
            push_completion_for_ring(ring, sqe.user_data, res, 0);
            Ok(DispatchOutcome::CompletedInline)
        }

        // Unknown opcode
        _ => Err(EINVAL),
    }
}
