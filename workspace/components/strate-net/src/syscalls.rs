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

//! Domain-specific syscall wrappers for the network strate.
use strat9_syscall::syscall1;

pub use strat9_syscall::{
    call,
    data::TimeSpec,
    error::{self, Error},
    number, syscall2,
};

pub type Result<T> = error::Result<T>;

/// Implements net recv.
pub fn net_recv(buf: &mut [u8]) -> Result<usize> {
    call::net_recv(buf)
}

/// Open the default NIC and install a `Nic` capability for this task.
pub fn net_open() -> Result<u64> {
    unsafe { syscall1(strat9_abi::syscall::SYS_NET_OPEN, 0).map(|handle| handle as u64) }
}

/// Implements net send.
pub fn net_send(buf: &[u8]) -> Result<usize> {
    call::net_send(buf)
}

/// Implements net info.
pub fn net_info(info_type: u64, buf: &mut [u8]) -> Result<usize> {
    call::net_info(info_type as usize, buf.as_mut_ptr() as usize)
}

/// Implements clock gettime ns.
pub fn clock_gettime_ns() -> Result<u64> {
    let mut ts = TimeSpec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    call::clock_gettime(1 /* CLOCK_MONOTONIC */, &mut ts)?;
    Ok((ts.tv_sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(ts.tv_nsec as u64))
}

/// Wall-clock time (`CLOCK_REALTIME`) as `(seconds, nanoseconds)` since the
/// Unix epoch, or `(0, 0)` if the clock is unavailable. Used for file
/// timestamps only; protocol timers use [`clock_gettime_ns`] (monotonic).
pub fn realtime() -> (i64, u32) {
    let mut ts = TimeSpec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    match call::clock_gettime(0 /* CLOCK_REALTIME */, &mut ts) {
        Ok(_) => (ts.tv_sec, ts.tv_nsec.clamp(0, 999_999_999) as u32),
        Err(_) => (0, 0),
    }
}

/// Implements nanosleep.
pub fn nanosleep(req: &TimeSpec) -> Result<()> {
    unsafe {
        syscall2(number::SYS_NANOSLEEP, req as *const TimeSpec as usize, 0)?;
        Ok(())
    }
}

/// Fill `buf` with kernel entropy. Returns the number of bytes written.
pub fn getrandom(buf: &mut [u8]) -> Result<usize> {
    call::getrandom(buf, 0)
}

/// Implements proc yield.
pub fn proc_yield() -> Result<()> {
    call::sched_yield()?;
    Ok(())
}

/// Implements ipc try recv.
pub fn ipc_try_recv(port: u64, msg: &mut crate::IpcMessage) -> Result<()> {
    call::ipc_try_recv(port as usize, msg)?;
    Ok(())
}

/// Implements debug log.
/// Register this task as the strate-net networking silo.
/// Called once during startup so the NIC IRQ handler can wake us.
pub fn net_register() -> Result<()> {
    unsafe { syscall1(strat9_abi::syscall::SYS_NET_REGISTER, 0)? };
    Ok(())
}

pub fn debug_log(msg: &str) {
    let _ = call::debug_log(msg.as_bytes());
}

/// Implements exit.
pub fn exit(code: usize) -> ! {
    call::exit(code)
}
