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

#![no_std]
#![no_main]
#![feature(alloc_error_handler)]

extern crate alloc;

use alloc::{format, string::String, vec::Vec};
use core::{alloc::Layout, panic::PanicInfo};
use strat9_syscall::{call, data::IpcMessage};
use talc::*;
use wasmi::{
    Caller, Config, Engine, Instance, Linker, Module, Store, StoreLimits, StoreLimitsBuilder,
};

// ---------------------------------------------------------------------------
// MEMORY MANAGEMENT (TALC + BRK)
// ---------------------------------------------------------------------------

struct BrkGrower;

impl OomHandler for BrkGrower {
    /// Implements handle oom.
    fn handle_oom(talc: &mut Talc<Self>, layout: Layout) -> Result<(), ()> {
        let current_brk = call::brk(0).map_err(|_| ())?;
        let need = layout
            .size()
            .max(layout.align())
            .checked_add(65536)
            .ok_or(())?;
        let growth = need & !4095;
        let target = current_brk.checked_add(growth).ok_or(())?;
        let new_brk = call::brk(target).map_err(|_| ())?;
        let actual = new_brk.saturating_sub(current_brk);
        if actual == 0 || new_brk < current_brk {
            return Err(());
        }
        unsafe {
            talc.claim(Span::from_base_size(current_brk as *mut u8, actual))
                .map_err(|_| ())?;
        }
        Ok(())
    }
}

#[global_allocator]
static ALLOCATOR: Talck<spin::Mutex<()>, BrkGrower> = Talck::new(Talc::new(BrkGrower));

#[alloc_error_handler]
/// Implements alloc error.
fn alloc_error(_layout: Layout) -> ! {
    let _ = call::debug_log(b"[strate-wasm] Fatal: OOM\n");
    call::exit(12);
}

// ---------------------------------------------------------------------------
// UTILITIES
// ---------------------------------------------------------------------------

/// Implements debug log.
fn debug_log(msg: &str) {
    let _ = call::debug_log(msg.as_bytes());
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    call::handle_panic("strate-wasm", info);
}

/// Implements extract string.
fn extract_string(payload: &[u8], offset: usize, len: usize) -> String {
    let Some(end) = offset.checked_add(len) else {
        return String::from("invalid");
    };
    if len == 0 || end > payload.len() {
        return String::from("invalid");
    }
    let slice = &payload[offset..end];
    let mut s = String::with_capacity(len);
    for &b in slice {
        if b.is_ascii() && !b.is_ascii_control() {
            s.push(b as char);
        } else {
            s.push('?');
        }
    }
    s
}

/// Implements send response.
fn send_response(original_sender: u64, status: u32) {
    let mut msg = IpcMessage::new(REPLY_MSG_TYPE);
    msg.sender = original_sender;
    msg.payload[0..4].copy_from_slice(&status.to_le_bytes());
    let _ = call::ipc_reply(&msg);
}

/// Sanitize an alias label so an IPC bootstrap message cannot inject path
/// separators or `..` segments into `/srv/strate-wasm/<label>`.
fn sanitize_label(raw: &str) -> String {
    let mut out = String::new();
    for &b in raw.as_bytes() {
        if out.len() >= 64 {
            break;
        }
        if b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.' {
            out.push(b as char);
        }
    }
    if out.is_empty() || out == "." || out == ".." {
        String::from("default")
    } else {
        out
    }
}

/// Implements bind runtime alias.
fn bind_runtime_alias(port_h: usize, label: &str) {
    let path = format!("/srv/strate-wasm/{}", label);
    let _ = call::ipc_bind_port(port_h, path.as_bytes());
}

/// Reads leb u32.
fn read_leb_u32(bytes: &[u8], mut idx: usize) -> Option<(u32, usize)> {
    let mut result: u32 = 0;
    let mut shift = 0u32;
    for i in 0..5 {
        let b = *bytes.get(idx)?;
        idx += 1;
        // The 5th byte may only contribute the low 4 bits of a u32.
        if i == 4 && (b & 0xf0) != 0 {
            return None;
        }
        result |= ((b & 0x7f) as u32) << shift;
        if (b & 0x80) == 0 {
            return Some((result, idx));
        }
        shift += 7;
    }
    None
}

/// Implements wasm effective len.
fn wasm_effective_len(bytes: &[u8]) -> Option<usize> {
    if bytes.len() < 8 {
        return None;
    }
    if bytes[0] != 0x00
        || bytes[1] != b'a'
        || bytes[2] != b's'
        || bytes[3] != b'm'
        || bytes[4] != 0x01
        || bytes[5] != 0x00
        || bytes[6] != 0x00
        || bytes[7] != 0x00
    {
        return None;
    }
    let mut i = 8usize;
    while i < bytes.len() {
        let id = bytes[i];
        if id > 12 {
            return Some(i);
        }
        i += 1;
        let (section_len, next) = read_leb_u32(bytes, i)?;
        i = next;
        let end = i.checked_add(section_len as usize)?;
        if end > bytes.len() {
            return None;
        }
        i = end;
    }
    Some(i)
}

// ---------------------------------------------------------------------------
// WASI / HOST FUNCTIONS
// ---------------------------------------------------------------------------

struct HostState {
    limits: StoreLimits,
    exit_code: Option<u32>,
}

/// Implements wasi fd write.
fn wasi_fd_write(
    mut caller: Caller<'_, HostState>,
    fd: u32,
    iovs_ptr: u32,
    iovs_len: u32,
    nwritten_ptr: u32,
) -> u32 {
    const MAX_IOVS: u32 = 64;
    const MAX_WRITE_TOTAL: usize = 256 * 1024;
    const WASI_EBADF: u32 = 8;
    const WASI_EFAULT: u32 = 21;
    const WASI_EINVAL: u32 = 28;

    let Some(memory) = caller.get_export("memory").and_then(|e| e.into_memory()) else {
        return WASI_EFAULT;
    };
    if fd != 1 && fd != 2 {
        return WASI_EBADF; // only stdout/stderr
    }
    if iovs_len > MAX_IOVS {
        return WASI_EINVAL;
    }
    let mut total_written: u32 = 0;
    let mut out_buf = [0u8; 4096];
    let mut error = false;
    'iovs: for i in 0..iovs_len {
        if total_written as usize >= MAX_WRITE_TOTAL {
            break;
        }
        let Some(base_addr) = (iovs_ptr as usize).checked_add((i as usize) * 8) else {
            error = true;
            break;
        };
        let mut iov_desc = [0u8; 8];
        if memory.read(&caller, base_addr, &mut iov_desc).is_err() {
            error = true;
            break;
        }
        let buf_ptr = u32::from_le_bytes([iov_desc[0], iov_desc[1], iov_desc[2], iov_desc[3]]);
        let buf_len = u32::from_le_bytes([iov_desc[4], iov_desc[5], iov_desc[6], iov_desc[7]]);
        let budget = MAX_WRITE_TOTAL.saturating_sub(total_written as usize);
        let limit = (buf_len as usize).min(budget);
        let mut done = 0usize;
        while done < limit {
            let chunk = (limit - done).min(out_buf.len());
            let Some(addr) = buf_ptr.checked_add(done as u32) else {
                error = true;
                break 'iovs;
            };
            if memory
                .read(&caller, addr as usize, &mut out_buf[..chunk])
                .is_err()
            {
                error = true;
                break 'iovs;
            }
            match call::write(fd as usize, &out_buf[..chunk]) {
                Ok(n) => {
                    let n = n.min(chunk);
                    if n == 0 {
                        break 'iovs;
                    }
                    total_written = total_written.saturating_add(n as u32);
                    done += n;
                    if n < chunk {
                        break 'iovs;
                    }
                }
                Err(_) => break 'iovs,
            }
        }
        if done < buf_len as usize {
            // Budget reached or short write: report what was written.
            break;
        }
    }
    let _ = memory.write(
        &mut caller,
        nwritten_ptr as usize,
        &total_written.to_le_bytes(),
    );
    if error && total_written == 0 {
        WASI_EFAULT
    } else {
        0
    }
}

/// Implements wasi environ get.
fn wasi_environ_get(_caller: Caller<'_, HostState>, _environ: u32, _environ_buf: u32) -> u32 {
    0
}
/// Implements wasi environ sizes get.
fn wasi_environ_sizes_get(mut caller: Caller<'_, HostState>, count_ptr: u32, size_ptr: u32) -> u32 {
    let Some(memory) = caller.get_export("memory").and_then(|e| e.into_memory()) else {
        return 1;
    };
    if memory
        .write(&mut caller, count_ptr as usize, &0u32.to_le_bytes())
        .is_err()
        || memory
            .write(&mut caller, size_ptr as usize, &0u32.to_le_bytes())
            .is_err()
    {
        return 21;
    }
    0
}
/// Implements wasi proc exit.
fn wasi_proc_exit(mut caller: Caller<'_, HostState>, code: u32) -> Result<(), wasmi::Error> {
    caller.data_mut().exit_code = Some(code);
    Err(wasmi::Error::new("proc_exit"))
}

// ---------------------------------------------------------------------------
// IPC PROTOCOL
// ---------------------------------------------------------------------------

const OP_WASM_LOAD_PATH: u32 = 0x100;
const OP_WASM_RUN_MAIN: u32 = 0x102;
const OP_BOOTSTRAP: u32 = 0x10;
const REPLY_MSG_TYPE: u32 = 0x80;

const RESP_OK: u32 = 0x0;
const RESP_ERR_OPEN: u32 = 0x10;
const RESP_ERR_READ: u32 = 0x11;
const RESP_ERR_MODULE: u32 = 0x12;
const RESP_ERR_INSTANTIATE: u32 = 0x13;
#[allow(dead_code)] // Reserved response code kept for IPC protocol completeness.
const RESP_ERR_START: u32 = 0x14;
const RESP_ERR_NO_INSTANCE: u32 = 0x20;
const RESP_ERR_NO_ENTRY: u32 = 0x21;
const RESP_ERR_RUN: u32 = 0x22;
const RESP_ERR_TOO_LARGE: u32 = 0x23;
const RESP_ERR_UNSUPPORTED: u32 = 0x24;

const MAX_WASM_SIZE: usize = 16 * 1024 * 1024;

// ---------------------------------------------------------------------------
// MAIN
// ---------------------------------------------------------------------------

#[unsafe(no_mangle)]
/// Implements start.
pub unsafe extern "C" fn _start() -> ! {
    let mut config = Config::default();
    config.consume_fuel(true);

    let engine = Engine::new(&config);
    let mut linker = Linker::new(&engine);
    let limits = StoreLimitsBuilder::new()
        .memory_size(16 * 1024 * 1024)
        .memories(1)
        .tables(4)
        .table_elements(4096)
        .instances(2)
        .build();
    let mut store = Store::new(
        &engine,
        HostState {
            limits,
            exit_code: None,
        },
    );
    store.limiter(|state| &mut state.limits);

    let _ = linker.define(
        "wasi_snapshot_preview1",
        "fd_write",
        wasmi::Func::wrap(&mut store, wasi_fd_write),
    );
    let _ = linker.define(
        "wasi_snapshot_preview1",
        "proc_exit",
        wasmi::Func::wrap(&mut store, wasi_proc_exit),
    );
    let _ = linker.define(
        "wasi_snapshot_preview1",
        "environ_get",
        wasmi::Func::wrap(&mut store, wasi_environ_get),
    );
    let _ = linker.define(
        "wasi_snapshot_preview1",
        "environ_sizes_get",
        wasmi::Func::wrap(&mut store, wasi_environ_sizes_get),
    );

    let mut label = String::from("default");
    let mut queued_msg: Option<IpcMessage> = None;

    // We need a port to bind to
    let port_h = call::ipc_create_port(0).expect("failed to create port");
    let _ = call::ipc_bind_port(port_h, b"/srv/strate-wasm/bootstrap");

    let mut b_msg = IpcMessage::new(0);
    if call::ipc_try_recv(port_h, &mut b_msg).is_ok() {
        if b_msg.msg_type == OP_BOOTSTRAP {
            label = sanitize_label(&extract_string(&b_msg.payload, 1, b_msg.payload[0] as usize));
            send_response(b_msg.sender, RESP_OK);
        } else {
            queued_msg = Some(b_msg);
        }
    }

    bind_runtime_alias(port_h, &label);
    let final_path = format!("/srv/strate-wasm/{}", label);
    debug_log("[strate-wasm] running: ");
    debug_log(&final_path);
    debug_log("\n");

    let mut current_instance: Option<Instance> = None;

    loop {
        let msg = if let Some(m) = queued_msg.take() {
            m
        } else {
            let mut m = IpcMessage::new(0);
            if call::ipc_recv(port_h, &mut m).is_err() {
                let _ = call::sched_yield();
                continue;
            }
            m
        };
        let src = msg.sender;
        match msg.msg_type {
            OP_BOOTSTRAP => {
                let new_label =
                    sanitize_label(&extract_string(&msg.payload, 1, msg.payload[0] as usize));
                bind_runtime_alias(port_h, &new_label);
                send_response(src, RESP_OK);
            }
            OP_WASM_LOAD_PATH => {
                let path = extract_string(&msg.payload, 1, msg.payload[0] as usize);
                let mut wasm_bytes = Vec::new();
                if let Ok(fd) = call::openat(0, &path, 0x1, 0) {
                    let mut chunk = [0u8; 4096];
                    let mut read_failed = false;
                    let mut too_large = false;
                    loop {
                        match call::read(fd, &mut chunk) {
                            Ok(0) => break,
                            Ok(n) => {
                                let n = core::cmp::min(n, chunk.len());
                                if n == 0 {
                                    break;
                                }
                                if wasm_bytes.len().saturating_add(n) > MAX_WASM_SIZE {
                                    too_large = true;
                                    break;
                                }
                                wasm_bytes.extend_from_slice(&chunk[..n]);
                            }
                            Err(_) => {
                                read_failed = true;
                                break;
                            }
                        }
                    }
                    let _ = call::close(fd);

                    if too_large {
                        debug_log("[strate-wasm] load error: too large\n");
                        send_response(src, RESP_ERR_TOO_LARGE);
                        continue;
                    }
                    if read_failed {
                        debug_log("[strate-wasm] load error: read\n");
                        send_response(src, RESP_ERR_READ);
                        continue;
                    }

                    if wasm_bytes.is_empty() {
                        debug_log("[strate-wasm] load error: empty\n");
                        send_response(src, RESP_ERR_READ);
                        continue;
                    }

                    let trimmed_len = wasm_bytes
                        .iter()
                        .rposition(|&b| b != 0)
                        .map(|i| i + 1)
                        .unwrap_or(0);
                    if trimmed_len == 0 {
                        debug_log("[strate-wasm] load error: all-zero image\n");
                        send_response(src, RESP_ERR_MODULE);
                        continue;
                    }
                    let trimmed = &wasm_bytes[..trimmed_len];
                    let Some(effective_len) = wasm_effective_len(trimmed) else {
                        debug_log("[strate-wasm] load error: bad magic\n");
                        send_response(src, RESP_ERR_MODULE);
                        continue;
                    };
                    let module_bytes = &trimmed[..effective_len];

                    match Module::new(&engine, module_bytes) {
                        Ok(module) => {
                            // Start functions and active data segments also consume
                            // fuel; without resetting it a module with a start
                            // section would run with zero fuel or unbounded fuel.
                            let _ = store.set_fuel(10_000_000);
                            match linker.instantiate_and_start(&mut store, &module) {
                            Ok(inst) => {
                                current_instance = Some(inst);
                                send_response(src, RESP_OK);
                            }
                            Err(_) => {
                                debug_log("[strate-wasm] load error: instantiate\n");
                                send_response(src, RESP_ERR_INSTANTIATE)
                            }
                            }
                        }
                        Err(_) => {
                            let line = format!(
                                "[strate-wasm] load error: module parse failed (len={})\n",
                                module_bytes.len()
                            );
                            debug_log(&line);
                            send_response(src, RESP_ERR_MODULE)
                        }
                    }
                } else {
                    debug_log("[strate-wasm] load error: open\n");
                    send_response(src, RESP_ERR_OPEN);
                }
            }

            OP_WASM_RUN_MAIN => {
                if let Some(ref instance) = current_instance {
                    store.data_mut().exit_code = None;
                    let _ = store.set_fuel(10_000_000);
                    if let Ok(func) = instance.get_typed_func::<(), ()>(&store, "_start") {
                        match func.call(&mut store, ()) {
                            Ok(_) => send_response(src, RESP_OK),
                            Err(_) => {
                                if store.data().exit_code.is_some() {
                                    send_response(src, RESP_OK);
                                } else {
                                    debug_log("[strate-wasm] run error: trap\n");
                                    send_response(src, RESP_ERR_RUN);
                                }
                            }
                        }
                    } else {
                        debug_log("[strate-wasm] run error: no _start\n");
                        send_response(src, RESP_ERR_NO_ENTRY);
                    }
                } else {
                    debug_log("[strate-wasm] run error: no instance\n");
                    send_response(src, RESP_ERR_NO_INSTANCE);
                }
            }

            _ => {
                send_response(src, RESP_ERR_UNSUPPORTED);
            }
        }
    }
}
