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

//! Network driver integration layer.
//!
//! Thin kernel glue that wires external crates (`net-core`, `e1000`, …)
//! to kernel services (PCI, DMA allocator, VFS schemes).

pub mod common;
pub mod data_plane;
pub mod e1000_drv;
pub mod e1000e_drv;
pub mod hotplug;
pub mod igc_drv;
pub mod iwlwifi_drv;
pub mod net_queue;
#[cfg(target_arch = "x86_64")]
pub mod pcnet_drv;
#[cfg(target_arch = "x86_64")]
pub mod rtl8139_drv;
pub mod scheme;
pub mod switch;
pub mod virtio_net;

pub use net_core::{NetError, NetMedia, NetworkDevice, MTU};
use crate::hardware::pci_client;

use alloc::{format, string::String, sync::Arc, vec::Vec};
use spin::RwLock;

struct NetDeviceEntry {
    iface: String,
    device: Arc<dyn NetworkDevice>,
}

static NET_DEVICES: RwLock<Vec<NetDeviceEntry>> = RwLock::new(Vec::new());

/// Map a driver name to a FreeBSD-style interface prefix.
///
/// | Driver          | Prefix   | Example |
/// |-----------------|----------|---------|
/// | e1000 / Intel   | `em`     | `em0`   |
/// | VirtIO-net      | `vtnet`  | `vtnet0`|
/// | (other)         | `net`    | `net0`  |
fn bsd_prefix(driver_name: &str) -> &'static str {
    let lower = driver_name.as_bytes();
    // Match common patterns without pulling in a full lowercase comparison
    if lower.len() >= 4
        && (lower[0] | 0x20) == b'e'
        && (lower[1] | 0x20) == b'1'
        && lower[2] == b'0'
        && lower[3] == b'0'
    {
        return "em"; // Intel PRO/1000 family
    }
    if lower.len() >= 6
        && (lower[0] | 0x20) == b'v'
        && (lower[1] | 0x20) == b'i'
        && (lower[2] | 0x20) == b'r'
        && (lower[3] | 0x20) == b't'
        && (lower[4] | 0x20) == b'i'
        && (lower[5] | 0x20) == b'o'
    {
        return "vtnet"; // VirtIO
    }
    if lower.len() >= 3
        && (lower[0] | 0x20) == b'i'
        && (lower[1] | 0x20) == b'w'
        && (lower[2] | 0x20) == b'l'
    {
        return "wlan"; // Intel Wi-Fi
    }
    "net" // fallback
}

/// Counters per-prefix so that `em0`, `em1`, `vtnet0` are independent.
static PREFIX_COUNTERS: RwLock<Vec<(String, usize)>> = RwLock::new(Vec::new());

/// Performs the next index for operation.
fn next_index_for(prefix: &str) -> usize {
    let mut counters = PREFIX_COUNTERS.write();
    for entry in counters.iter_mut() {
        if entry.0 == prefix {
            let idx = entry.1;
            entry.1 += 1;
            return idx;
        }
    }
    counters.push((String::from(prefix), 1));
    0
}

// ---------------------------------------------------------------------------
// NIC interrupt dispatch (see idt.rs:nic_handler)
// ---------------------------------------------------------------------------

/// IRQ line of the first registered NIC.  Written once by the NIC driver's
/// `init()`; read by `nic_handler` in the IDT to send EOI.
pub static NIC_IRQ_LINE: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0xFF);
/// Resource id of the default device, used by the IRQ path to resolve queues.
pub static NIC_RESOURCE: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Count of NIC IRQs that arrived before any driver registered a device.
/// Kept as a counter (not a log) so a shared or unmapped vector cannot
/// flood the console.
static NIC_SPURIOUS_IRQS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// Number of NIC IRQs seen with no device registered.
pub fn spurious_irq_count() -> u32 {
    NIC_SPURIOUS_IRQS.load(core::sync::atomic::Ordering::Relaxed)
}

struct NicIrqBinding {
    irq: u8,
    resource: usize,
    device: Arc<dyn NetworkDevice>,
}

/// Per-device IRQ bindings. Multiple NICs may share the same vector (INTx)
/// or use distinct MSI/MSI-X vectors; the IDT handler iterates all bindings
/// and each device acknowledges its own interrupt source.
static IRQ_BINDINGS: crate::sync::SpinLock<Vec<NicIrqBinding>> =
    crate::sync::SpinLock::new(Vec::new());

/// Store a NIC device reference and its IRQ line for the IDT handler.
///
/// Called from NIC drivers (`e1000_drv`, `e1000e_drv`, `virtio_net`, …)
/// after successful initialisation. Can be called for every NIC instance.
pub fn set_nic_device(dev: Arc<dyn NetworkDevice>, irq: u8) {
    let resource = device_resource_id(&dev);
    {
        let mut bindings = IRQ_BINDINGS.lock();
        bindings.retain(|b| b.resource != resource);
        bindings.push(NicIrqBinding {
            irq,
            resource,
            device: dev,
        });
        if NIC_IRQ_LINE.load(core::sync::atomic::Ordering::Relaxed) == 0xFF {
            NIC_IRQ_LINE.store(irq, core::sync::atomic::Ordering::Relaxed);
        }
    }
    if NIC_RESOURCE.load(core::sync::atomic::Ordering::Acquire) == 0 {
        NIC_RESOURCE.store(resource, core::sync::atomic::Ordering::Release);
    }
    log::info!(
        "NIC dispatch registered for IRQ {} (resource {:#x})",
        irq,
        resource
    );
}

/// Number of IRQ-bound NIC devices.
pub fn nic_irq_count() -> usize {
    IRQ_BINDINGS.lock().len()
}

/// True when a NIC IRQ handler is registered (N2 rings will be drained).
///
/// Syscall TX uses the N2 ring only in this case; otherwise it transmits
/// directly so packets are not stuck in an undrained ring.
pub fn nic_irq_ready() -> bool {
    !IRQ_BINDINGS.lock().is_empty()
}

// ---------------------------------------------------------------------------
// strate-net wakeup on NIC IRQ (point 1)
// ---------------------------------------------------------------------------

/// Cached task ID of the strate-net process, registered from the boot
/// sequence after strate-net is spawned.  Zero = not yet known; the NIC
/// handler will skip the wakeup and rely on strate-net's periodic polling.
///
/// # TODO
///
/// Wire up registration : either via a syscall from strate-net itself or
/// by scanning `get_all_tasks()` from a safe (non-IRQ) context after init
/// spawns strate-net.
static STRATE_NET_TID: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Register the strate-net task ID so the NIC IRQ handler can wake it.
pub fn register_strate_net_tid(tid: u64) {
    STRATE_NET_TID.store(tid, core::sync::atomic::Ordering::Relaxed);
    log::info!("NIC: strate-net task {} registered for IRQ wakeup", tid);
}

/// Read back the registered strate-net task ID (0 = not registered).
pub fn registered_strate_net_tid() -> u64 {
    STRATE_NET_TID.load(core::sync::atomic::Ordering::Relaxed)
}

/// FNV-1a hash over the L3/L4 bytes, used for software RSS steering.
fn frame_hash(frame: &[u8]) -> u32 {
    let start = core::cmp::min(frame.len(), 14);
    let mut hash = 0x811c_9dc5u32;
    for byte in &frame[start..] {
        hash ^= *byte as u32;
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

/// Called from `idt.rs:nic_handler`.  Dispatches to every IRQ-bound NIC:
/// each device acknowledges its own interrupt source (ICR), updates link state
/// and drains RX into the N2 data plane.
///
/// This runs in interrupt context: it is deliberately bounded, performs no
/// allocation, no logging and no TX work.  TX is drained by `flush_tx()`.
pub fn handle_interrupt() {
    // Snapshot the bindings without holding the IRQ-safe lock while touching
    // the data plane or the device. Bounded by the number of NICs (usually 1-4).
    let bindings: Vec<(Arc<dyn NetworkDevice>, u64)> = {
        let guard = IRQ_BINDINGS.lock();
        if guard.is_empty() {
            NIC_SPURIOUS_IRQS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            return;
        }
        guard
            .iter()
            .map(|b| (b.device.clone(), b.resource as u64))
            .collect()
    };

    for (dev, resource) in bindings {
        handle_device_interrupt(&dev, resource);
    }

    let tid_u64 = STRATE_NET_TID.load(core::sync::atomic::Ordering::Relaxed);
    if tid_u64 != 0 {
        let _ = crate::process::scheduler::wake_task(crate::process::TaskId(tid_u64));
    }
}

/// Phase 1/2 for one NIC: acknowledge, update link, drain RX ring.
fn handle_device_interrupt(dev: &Arc<dyn NetworkDevice>, resource: u64) {
    dev.handle_interrupt();

    hotplug::update_link(resource, dev.link_up(), dev.epoch());
    let (queue_count, queue0) = {
        let guard = NIC_DATA_PLANE.lock();
        match guard.as_ref() {
            Some(dp) => (dp.queue_count_for(resource), dp.queue_for(resource, 0)),
            None => (0, None),
        }
    };
    if let Some(queue) = queue0 {
        queue
            .header()
            .irq_count
            .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    }
    if queue_count == 0 {
        return;
    }

    let mut buf = [0u8; 2048];
    let mut budget = 64usize;
    while budget > 0 {
        budget -= 1;
        match dev.receive(&mut buf) {
            Ok(n) if n > 0 => {
                let qid = (frame_hash(&buf[..n]) % queue_count as u32) as u16;
                let pushed = {
                    let guard = NIC_DATA_PLANE.lock();
                    guard
                        .as_ref()
                        .map(|dp| dp.push_rx_for(resource, qid, &buf[..n]))
                        .unwrap_or(false)
                };
                if !pushed {
                    break;
                }
                if let Some(queue) = {
                    let guard = NIC_DATA_PLANE.lock();
                    guard.as_ref().and_then(|dp| dp.queue_for(resource, qid))
                } {
                    queue.set_link(dev.link_up(), 0);
                    queue.event.notify();
                }
            }
            _ => break,
        }
    }
}

/// Drain queued TX frames into the device.
///
/// Called from `SYS_NET_SEND` after publishing a frame, so a transmit never
/// depends on an unrelated RX interrupt.  Returns the number of frames
/// handed to the device.
pub fn flush_tx_for(resource: u64, qid: u16) -> usize {
    let dev = match get_device_by_resource(resource as usize).or_else(get_default_device) {
        Some(dev) => dev,
        None => return 0,
    };

    let mut sent = 0usize;
    let mut buf = [0u8; 2048];
    loop {
        let next = {
            let guard = NIC_DATA_PLANE.lock();
            match guard.as_ref() {
                Some(dp) => dp.pop_tx_for(resource, qid, &mut buf),
                None => break,
            }
        };
        match next {
            Ok(Some(n)) => {
                if dev.transmit(&buf[..n]).is_err() {
                    break;
                }
                sent += 1;
            }
            _ => break,
        }
    }
    sent
}

/// Default device resource id (0 when no NIC).
pub fn default_resource() -> u64 {
    NIC_RESOURCE.load(core::sync::atomic::Ordering::Acquire) as u64
}

/// Default device queue count.
pub fn default_queue_count() -> u16 {
    let resource = default_resource();
    NIC_DATA_PLANE
        .lock()
        .as_ref()
        .map(|dp| dp.queue_count_for(resource))
        .unwrap_or(0)
}

/// Legacy flat-index flush (used by `SYS_NET_SEND`).
pub fn flush_tx(queue_index: usize) -> usize {
    let dev = match get_default_device() {
        Some(dev) => dev,
        None => return 0,
    };
    let mut sent = 0usize;
    let mut buf = [0u8; 2048];
    loop {
        let next = {
            let guard = NIC_DATA_PLANE.lock();
            match guard.as_ref() {
                Some(dp) => dp.pop_tx(queue_index, &mut buf),
                None => break,
            }
        };
        match next {
            Ok(Some(n)) => {
                if dev.transmit(&buf[..n]).is_err() {
                    break;
                }
                sent += 1;
            }
            _ => break,
        }
    }
    sent
}

/// Performs the register device operation.
pub fn register_device(device: Arc<dyn NetworkDevice>) -> String {
    let prefix = bsd_prefix(device.name());
    let idx = next_index_for(prefix);
    let iface = format!("{}{}", prefix, idx);
    let mac = device.mac_address();
    log::info!(
        "[net] {} -> {} (MAC {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x})",
        device.name(),
        iface,
        mac[0],
        mac[1],
        mac[2],
        mac[3],
        mac[4],
        mac[5],
    );
    let mut devs = NET_DEVICES.write();
    devs.push(NetDeviceEntry {
        iface: iface.clone(),
        device: device.clone(),
    });
    drop(devs);

    hotplug::set_initial_link(device.link_up());
    hotplug::push(hotplug::DeviceEvent::new(
        strat9_abi::net::event::DEVICE_ADD,
        device_resource_id(&device) as u64,
        device.epoch(),
        0,
    ));
    iface
}

/// Remove a device from the registry and publish a `Remove` event.
///
/// The data plane keeps the queue alive until its `Arc` is dropped, so a
/// stale mapping cannot be freed under a running consumer.
pub fn unregister_device(resource: usize) -> bool {
    let removed = {
        let mut devs = NET_DEVICES.write();
        if let Some(pos) = devs
            .iter()
            .position(|entry| device_resource_id(&entry.device) == resource)
        {
            Some(devs.remove(pos))
        } else {
            None
        }
    };
    if let Some(entry) = removed {
        let default_removed =
            NIC_RESOURCE.load(core::sync::atomic::Ordering::Acquire) == resource;
        let (next_irq, next_resource) = {
            let mut bindings = IRQ_BINDINGS.lock();
            bindings.retain(|b| b.resource != resource);
            if default_removed {
                match bindings.first() {
                    Some(first) => (first.irq, first.resource),
                    None => (0xFF, 0),
                }
            } else {
                (
                    NIC_IRQ_LINE.load(core::sync::atomic::Ordering::Relaxed),
                    NIC_RESOURCE.load(core::sync::atomic::Ordering::Acquire),
                )
            }
        };
        if default_removed {
            NIC_IRQ_LINE.store(next_irq, core::sync::atomic::Ordering::Relaxed);
            NIC_RESOURCE.store(next_resource, core::sync::atomic::Ordering::Release);
        }
        hotplug::push(hotplug::DeviceEvent::new(
            strat9_abi::net::event::DEVICE_REMOVE,
            resource as u64,
            entry.device.epoch(),
            0,
        ));
        true
    } else {
        false
    }
}

/// Quiesce every registered device and publish the event.
pub fn quiesce_all() {
    for entry in NET_DEVICES.read().iter() {
        let _ = entry.device.quiesce();
        hotplug::push(hotplug::DeviceEvent::new(
            strat9_abi::net::event::QUIESCE,
            device_resource_id(&entry.device) as u64,
            entry.device.epoch(),
            0,
        ));
    }
}

/// Resume every registered device after a quiesce.
pub fn resume_all() {
    for entry in NET_DEVICES.read().iter() {
        let _ = entry.device.resume();
    }
}

/// Returns device.
pub fn get_device(name: &str) -> Option<Arc<dyn NetworkDevice>> {
    NET_DEVICES
        .read()
        .iter()
        .find(|e| e.iface == name)
        .map(|e| e.device.clone())
}

/// Returns default device.
pub fn get_default_device() -> Option<Arc<dyn NetworkDevice>> {
    NET_DEVICES.read().first().map(|e| e.device.clone())
}

/// Stable resource id used by `ResourceType::Nic` capabilities.
///
/// The `Arc` allocation is stable for the lifetime of the device, so its
/// address is a safe opaque id as long as the registry holds the `Arc`.
pub fn device_resource_id(device: &Arc<dyn NetworkDevice>) -> usize {
    Arc::as_ptr(device) as *const () as usize
}

/// Look up a device by the opaque resource id stored in a capability.
pub fn get_device_by_resource(resource: usize) -> Option<Arc<dyn NetworkDevice>> {
    NET_DEVICES
        .read()
        .iter()
        .find(|entry| device_resource_id(&entry.device) == resource)
        .map(|entry| entry.device.clone())
}

/// Default device plus its capability resource id.
pub fn default_device_with_id() -> Option<(Arc<dyn NetworkDevice>, usize)> {
    NET_DEVICES
        .read()
        .first()
        .map(|entry| (entry.device.clone(), device_resource_id(&entry.device)))
}

/// Performs the list interfaces operation.
pub fn list_interfaces() -> Vec<String> {
    NET_DEVICES.read().iter().map(|e| e.iface.clone()).collect()
}

/// Call `poll()` on every registered NIC (watchdog + link check).
/// Safe from deferred-work / idle / syscall-return contexts only :
/// not from the hardirq swapgs window.
pub fn poll_all() {
    {
        let guard = NET_DEVICES.read();
        for entry in guard.iter() {
            entry.device.poll();
        }
    }

    // When no IRQ path is wired, opportunistically drain HW into N2
    // (and N2 TX onto the wire) so strate-net keeps making progress.
    if !nic_irq_ready() {
        service_data_plane_polling();
    }
}

/// Drain RX HW → N2 and N2 TX → HW without relying on a NIC IRQ.
fn service_data_plane_polling() {
    let device = match get_default_device() {
        Some(d) => d,
        None => return,
    };
    let dp_guard = NIC_DATA_PLANE.lock();
    let dp = match dp_guard.as_ref() {
        Some(dp) => dp,
        None => {
            // No N2: direct RX is handled by sys_net_recv itself.
            return;
        }
    };

    let mut buf = [0u8; 2048];
    let mut rx_count = 0usize;
    while rx_count < 8 {
        let n = match device.receive(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        if !dp.push_rx(0, &buf[..n]) {
            break;
        }
        rx_count += 1;
    }
    if rx_count > 0 {
        dp.notify_rx_consumer(0);
    }

    let mut tx_buf = [0u8; 2048];
    while let Ok(Some(n)) = dp.pop_tx(0, &mut tx_buf) {
        if device.transmit(&tx_buf[..n]).is_err() {
            break;
        }
    }
}

/// Try to discover strate-net and cache its task ID.
pub fn try_register_strate_net() {
    if STRATE_NET_TID.load(core::sync::atomic::Ordering::Relaxed) != 0 {
        return;
    }
    if let Some(tasks) = crate::process::get_all_tasks() {
        for t in &tasks {
            if t.name == "strate-net" {
                register_strate_net_tid(t.id.0);
                return;
            }
        }
    }
}

fn probe_e1000e() -> Result<(), &'static str> {
    e1000e_drv::init();
    Ok(())
}
fn probe_igc() -> Result<(), &'static str> {
    igc_drv::init();
    Ok(())
}
fn probe_e1000() -> Result<(), &'static str> {
    e1000_drv::init();
    Ok(())
}
fn probe_virtio_net() -> Result<(), &'static str> {
    virtio_net::init();
    Ok(())
}
fn probe_iwlwifi() -> Result<(), &'static str> {
    iwlwifi_drv::init();
    Ok(())
}

const NET_INTEL_CRIT: [pci_client::ProbeCriteria; 1] = [pci_client::ProbeCriteria {
    vendor_id: Some(pci_client::vendor::INTEL),
    device_id: None,
    class_code: Some(pci_client::class::NETWORK),
    subclass: None,
    prog_if: None,
}];
const NET_ANY_CRIT: [pci_client::ProbeCriteria; 1] = [pci_client::ProbeCriteria {
    vendor_id: None,
    device_id: None,
    class_code: Some(pci_client::class::NETWORK),
    subclass: None,
    prog_if: None,
}];

crate::driver_descriptor!(DRIVER_E1000E, "e1000e", crate::hardware::driver::DriverClass::Net, 10, &NET_INTEL_CRIT, probe_e1000e);
crate::driver_descriptor!(DRIVER_IGC, "igc", crate::hardware::driver::DriverClass::Net, 20, &NET_INTEL_CRIT, probe_igc);
crate::driver_descriptor!(DRIVER_E1000, "e1000", crate::hardware::driver::DriverClass::Net, 30, &NET_INTEL_CRIT, probe_e1000);
crate::driver_descriptor!(DRIVER_VIRTIO_NET, "virtio_net", crate::hardware::driver::DriverClass::Net, 40, &NET_ANY_CRIT, probe_virtio_net);
crate::driver_descriptor!(DRIVER_IWLWIFI, "iwlwifi", crate::hardware::driver::DriverClass::Net, 70, &NET_INTEL_CRIT, probe_iwlwifi);

#[cfg(target_arch = "x86_64")]
mod legacy_drivers {
    use super::{pcnet_drv, pci_client, rtl8139_drv};

    fn probe_pcnet() -> Result<(), &'static str> {
        pcnet_drv::init();
        Ok(())
    }
    fn probe_rtl8139() -> Result<(), &'static str> {
        rtl8139_drv::init();
        Ok(())
    }
    const NET_ANY_CRIT: [pci_client::ProbeCriteria; 1] = [pci_client::ProbeCriteria {
        vendor_id: None,
        device_id: None,
        class_code: Some(pci_client::class::NETWORK),
        subclass: None,
        prog_if: None,
    }];
    crate::driver_descriptor!(DRIVER_PCNET, "pcnet", crate::hardware::driver::DriverClass::Net, 50, &NET_ANY_CRIT, probe_pcnet);
    crate::driver_descriptor!(DRIVER_RTL8139, "rtl8139", crate::hardware::driver::DriverClass::Net, 60, &NET_ANY_CRIT, probe_rtl8139);
}

/// Performs the init operation.
pub fn init() {
    log::info!("[net] Scanning for network devices...");
    crate::hardware::driver::run_class(crate::hardware::driver::DriverClass::Net);
    if let Err(e) = scheme::register_net_scheme() {
        log::warn!("[net] Failed to register net scheme: {:?}", e);
    }
    // Initialise the N2 data plane if any NIC was registered.
    init_data_plane();
}

// ── N2 data-plane global instance ─────────────────────────────────────────

use crate::sync::SpinLock;
use data_plane::NicDataPlane;

/// Global NIC data plane, lazily initialised after NIC detection.
static NIC_DATA_PLANE: SpinLock<Option<NicDataPlane>> = SpinLock::new(None);

/// Initialise the data plane with one shared queue per registered device.
fn init_data_plane() {
    let devices: Vec<(u64, u16)> = NET_DEVICES
        .read()
        .iter()
        .map(|entry| {
            (
                device_resource_id(&entry.device) as u64,
                entry.device.queue_count().max(1),
            )
        })
        .collect();
    if devices.is_empty() {
        log::debug!("[net] No NIC devices found : skipping data plane init");
        return;
    }
    match NicDataPlane::new(&devices) {
        Ok(dp) => {
            {
                let entries = NET_DEVICES.read();
                for entry in entries.iter() {
                    let resource = device_resource_id(&entry.device) as u64;
                    dp.configure_device(
                        resource,
                        entry.device.features(),
                        entry.device.mtu() as u32,
                    );
                }
            }
            *NIC_DATA_PLANE.lock() = Some(dp);
            log::info!(
                "[net] data plane initialised with {} queue(s)",
                devices.len()
            );
        }
        Err(e) => {
            log::warn!("[net] Failed to initialise data plane: {}", e);
        }
    }
}

/// Access the global N2 data plane (returns None if not yet initialised).
pub fn data_plane() -> &'static SpinLock<Option<NicDataPlane>> {
    &NIC_DATA_PLANE
}

/// Number of active data-plane queues.
pub fn queue_count() -> usize {
    NIC_DATA_PLANE
        .lock()
        .as_ref()
        .map(|dp| dp.queue_count())
        .unwrap_or(0)
}
