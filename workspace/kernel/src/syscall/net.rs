//! Network syscall handlers.
//!
//! Implements the userspace networking interface: send, recv, and info.

use super::error::SyscallError;
use crate::{
    hardware::nic,
    ipc::port::{self, PortId},
    memory::{UserSliceRead, UserSliceWrite},
    process::TaskId,
};
use core::sync::atomic::{AtomicU32, Ordering};

/// Maximum Ethernet frame handled by the network syscalls (header included).
///
/// Bounds the on-stack buffer and the amount of caller-controlled data the
/// kernel is willing to move in one syscall.
const NET_MAX_FRAME: usize = nic::MTU;

/// Only the network silo registered through `SYS_NET_REGISTER` may use the
/// raw NIC syscalls.
///
/// Without this check any process could sniff, inject or destroy frames on
/// the shared hardware ring (`/dev/net` and the data plane are global).
fn require_net_silo() -> Result<(), SyscallError> {
    let task = crate::process::current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    let registered = nic::registered_strate_net_tid();
    if registered == 0 || registered != task.id.as_u64() {
        return Err(SyscallError::PermissionDenied);
    }
    Ok(())
}

/// Lock the N2 data plane without deadlocking against the NIC IRQ handler,
/// which takes the same lock from interrupt context.  If the IRQ owns it on
/// this CPU, yield so the handler can run to completion and release it.
fn lock_data_plane() -> crate::sync::SpinLockGuard<'static, Option<nic::data_plane::NicDataPlane>> {
    loop {
        if let Some(guard) = nic::data_plane().try_lock() {
            return guard;
        }
        crate::process::yield_task();
    }
}

/// Budget for logging network send errors to prevent log spam.
static NET_SEND_ERR_LOG_BUDGET: AtomicU32 = AtomicU32::new(32);
/// Budget for logging network receive errors to prevent log spam.
static NET_RECV_ERR_LOG_BUDGET: AtomicU32 = AtomicU32::new(32);
/// Budget for logging DHCP trace frames to prevent log spam.
static DHCP_TRACE_LOG_BUDGET: AtomicU32 = AtomicU32::new(64);

/// Parse and log a raw Ethernet frame if it looks like DHCP.
///
/// Only fires while the budget allows (64 frames), then goes silent.
fn trace_dhcp_frame(tag: &str, frame: &[u8]) {
    if frame.len() < 14 {
        return;
    }
    let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    if ethertype != 0x0800 {
        return;
    }
    if frame.len() < 34 {
        return;
    }
    let ip_hlen = ((frame[14] & 0x0f) as usize) * 4;
    if ip_hlen < 20 || frame.len() < 14 + ip_hlen + 8 {
        return;
    }
    if frame[23] != 17 {
        return;
    }
    let udp = 14 + ip_hlen;
    let src_port = u16::from_be_bytes([frame[udp], frame[udp + 1]]);
    let dst_port = u16::from_be_bytes([frame[udp + 2], frame[udp + 3]]);
    let is_dhcp = (src_port == 68 && dst_port == 67) || (src_port == 67 && dst_port == 68);
    if !is_dhcp {
        return;
    }
    // Only DHCP frames consume the budget, and a saturated budget never
    // wraps around into logging again.
    if DHCP_TRACE_LOG_BUDGET
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |v| v.checked_sub(1))
        .is_err()
    {
        return;
    }
    let mut xid: u32 = 0;
    let bootp = udp + 8;
    if frame.len() >= bootp + 8 {
        xid = u32::from_be_bytes([
            frame[bootp + 4],
            frame[bootp + 5],
            frame[bootp + 6],
            frame[bootp + 7],
        ]);
    }
    crate::serial_println!(
        "[dhcp-trace] {} src_port={} dst_port={} len={} xid=0x{:08x}",
        tag,
        src_port,
        dst_port,
        frame.len(),
        xid
    );
}

/// SYS_NET_RECV : Receive a raw Ethernet frame.
pub fn sys_net_recv(buf_ptr: u64, buf_len: u64) -> Result<u64, SyscallError> {
    require_net_silo()?;
    let requested = usize::try_from(buf_len).map_err(|_| SyscallError::InvalidArgument)?;
    if requested == 0 {
        return Err(SyscallError::InvalidArgument);
    }
    // Validate the user range before consuming a frame.
    UserSliceWrite::new(buf_ptr, requested)?;

    // Always receive into a frame-sized buffer: the ring pops the message
    // before checking the destination length, so a short caller buffer must
    // never be handed to it (that would silently drop the frame).
    let mut kbuf = [0u8; NET_MAX_FRAME];

    // Try N2 data-plane ring first (zero-copy path, filled by IRQ handler).
    let n = {
        let dp_guard = lock_data_plane();
        if let Some(ref dp) = *dp_guard {
            match dp.pop_rx(0, &mut kbuf) {
                Ok(Some(n)) => n,
                Ok(None) => return Err(SyscallError::Again),
                Err(_) => return Err(SyscallError::Again),
            }
        } else {
            // Fall back to direct HW receive (legacy path without N2).
            let device = crate::hardware::nic::get_default_device().ok_or(SyscallError::Again)?;
            match device.receive(&mut kbuf) {
                Ok(n) => n,
                Err(e) => {
                    let se = SyscallError::from(e);
                    if se != SyscallError::Again
                        && NET_RECV_ERR_LOG_BUDGET
                            .try_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                                v.checked_sub(1)
                            })
                            .is_ok()
                    {
                        crate::serial_println!("[net-sys] recv error: {:?} -> {}", e, se.name());
                    }
                    return Err(se);
                }
            }
        }
    };

    // Truncate to what the caller actually provided.
    let n = n.min(kbuf.len()).min(requested);
    trace_dhcp_frame("rx", &kbuf[..n]);
    let user = UserSliceWrite::new(buf_ptr, n)?;
    user.copy_from(&kbuf[..n]);
    Ok(n as u64)
}

/// SYS_NET_SEND : Transmit a raw Ethernet frame.
pub fn sys_net_send(buf_ptr: u64, buf_len: u64) -> Result<u64, SyscallError> {
    require_net_silo()?;
    let buf_len = usize::try_from(buf_len).map_err(|_| SyscallError::InvalidArgument)?;
    if buf_len == 0 || buf_len > NET_MAX_FRAME {
        return Err(SyscallError::InvalidArgument);
    }

    let user = UserSliceRead::new(buf_ptr, buf_len)?;
    let mut kbuf = [0u8; NET_MAX_FRAME];
    let copied = user.copy_to(&mut kbuf[..buf_len]);
    if copied != buf_len {
        return Err(SyscallError::Fault);
    }
    let frame = &kbuf[..buf_len];
    trace_dhcp_frame("tx", frame);

    // Try N2 data-plane TX ring first (deferred TX via IRQ handler).
    {
        let dp_guard = lock_data_plane();
        if let Some(ref dp) = *dp_guard {
            dp.push_tx(0, frame).map_err(|_| SyscallError::Again)?;
            dp.notify_tx_producer(0);
            return Ok(buf_len as u64);
        }
    }

    // Fall back to direct HW transmit (legacy path without N2).
    let device = nic::get_default_device().ok_or(SyscallError::Again)?;
    if let Err(e) = device.transmit(frame) {
        let se = SyscallError::from(e);
        if NET_SEND_ERR_LOG_BUDGET
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |v| v.checked_sub(1))
            .is_ok()
        {
            crate::serial_println!("[net-sys] send error: {:?} -> {}", e, se.name());
        }
        return Err(se);
    }

    Ok(buf_len as u64)
}

/// SYS_NET_REGISTER : Register the calling task as the strate-net silo.
///
/// Called once by strate-net during startup.  Stores the task ID for
/// IRQ-driven wakeup in the NIC handler.
pub fn sys_net_register() -> Result<u64, SyscallError> {
    // Registering for IRQ-driven NIC wakeup is a Hardware INTERRUPT operation.
    crate::silo::enforce_hardware_for_current_task(crate::silo::HardwareMode::INTERRUPT)?;
    let task = crate::process::current_task_clone().ok_or(SyscallError::PermissionDenied)?;

    // The caller must actually own the namespace entry it serves.
    let (port_raw, _remaining) = crate::namespace::resolve("/net").ok_or(SyscallError::NotFound)?;
    let port = port::get_port(PortId::from_u64(port_raw)).ok_or(SyscallError::BadHandle)?;
    if port.owner != task.id {
        return Err(SyscallError::PermissionDenied);
    }

    let current = nic::registered_strate_net_tid();
    if current != 0 && current != task.id.as_u64() {
        // A stale registration left by a dead task may be replaced; a
        // registration held by a live task may not.
        if crate::process::get_task_by_id(TaskId::from_u64(current)).is_some() {
            return Err(SyscallError::AlreadyExists);
        }
    }

    nic::register_strate_net_tid(task.id.as_u64());
    log::info!("[net] strate-net registered (tid={})", task.id.as_u64());
    Ok(0)
}

/// SYS_NET_INFO : Query network interface information.
///
/// `info_type` 0 returns the MAC address (6 bytes) into `buf_ptr`.
pub fn sys_net_info(info_type: u64, buf_ptr: u64) -> Result<u64, SyscallError> {
    require_net_silo()?;
    let device = nic::get_default_device().ok_or(SyscallError::Again)?;

    match info_type {
        0 => {
            let mac = device.mac_address();
            let user = UserSliceWrite::new(buf_ptr, 6)?;
            user.copy_from(&mac);
            Ok(6)
        }
        _ => Err(SyscallError::InvalidArgument),
    }
}
