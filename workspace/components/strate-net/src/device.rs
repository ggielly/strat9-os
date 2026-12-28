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

//! smoltcp device backend for strate-net.
//!
//! Two implementations:
//!
//! * [`SharedNetDevice`] : drives the kernel `NetQueue` region directly.
//!   RX/TX descriptors are read/written in mapped memory; no syscall and no
//!   copy between the kernel and the stack.
//! * [`LegacyNetDevice`] : the original `SYS_NET_RECV` / `SYS_NET_SEND`
//!   copy path, kept as a fallback when the shared region cannot be mapped.
//!
//! The `Device` trait is implemented once for the [`NetDevice`] enum so the
//! smoltcp `Interface` is monomorphised over a single type.

use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use alloc::sync::Arc;

use smoltcp::{
    phy::{self, Checksum, Device, DeviceCapabilities, Medium},
    time::Instant,
};
use strat9_abi::net::{NetFrameDesc, NetQueueHeader, NET_FRAME_SIZE, NET_POOL_SLOTS};
use strate_net::{
    limits::{self, MAX_FRAME_SIZE},
    syscalls::{call, net_recv, net_send, proc_yield, Error},
};

use crate::{log, log_errno, sleep_micros};

const NET_SEND_RETRY_LIMIT: usize = 8;

static RX_ERR_LOG_BUDGET: AtomicUsize = AtomicUsize::new(16);
static TX_ERR_LOG_BUDGET: AtomicUsize = AtomicUsize::new(16);
static RX_FRAME_COUNT: AtomicUsize = AtomicUsize::new(0);
static RX_ERR_COUNT: AtomicUsize = AtomicUsize::new(0);
static TX_SUCCESS_COUNT: AtomicUsize = AtomicUsize::new(0);
static TX_DROP_COUNT: AtomicUsize = AtomicUsize::new(0);

/// Snapshot of the device-level counters, exposed through `/net/stats`.
pub(crate) struct DeviceStats {
    pub(crate) rx_frames: usize,
    pub(crate) rx_errors: usize,
    pub(crate) tx_frames: usize,
    pub(crate) tx_drops: usize,
    pub(crate) nic_rx_frames: u64,
    pub(crate) nic_tx_frames: u64,
    pub(crate) nic_irqs: u64,
    pub(crate) nic_rx_dropped: u64,
    pub(crate) nic_tx_dropped: u64,
}

/// Backend selected at startup.
pub(crate) enum NetDevice {
    Shared(SharedNetDevice),
    Legacy(LegacyNetDevice),
}

impl NetDevice {
    /// Build the shared-memory backend from `SYS_NET_QUEUE_MAP`.
    ///
    /// # Safety
    /// `header` must point to a valid `NetQueueHeader` mapped read/write.
    pub(crate) unsafe fn shared(
        dev_handle: u64,
        queues: alloc::vec::Vec<SharedQueue>,
        mac: [u8; 6],
        features: u64,
    ) -> Self {
        NetDevice::Shared(SharedNetDevice {
            dev_handle,
            queues,
            mac,
            features,
            rr_rx: 0,
            rr_tx: 0,
        })
    }

    pub(crate) fn legacy() -> Self {
        NetDevice::Legacy(LegacyNetDevice)
    }

    /// Flush pending TX descriptors to the device (one doorbell per poll).
    pub(crate) fn flush(&mut self) {
        if let NetDevice::Shared(device) = self {
            device.flush();
        }
    }

    #[allow(dead_code)] // Retained device accessor.
    pub(crate) fn mac(&self) -> [u8; 6] {
        match self {
            NetDevice::Shared(device) => device.mac,
            NetDevice::Legacy(_) => [0; 6],
        }
    }

    /// Snapshot of stack counters plus kernel-shared queue counters.
    pub(crate) fn stats(&self) -> DeviceStats {
        let mut stats = DeviceStats {
            rx_frames: RX_FRAME_COUNT.load(Ordering::Relaxed),
            rx_errors: RX_ERR_COUNT.load(Ordering::Relaxed),
            tx_frames: TX_SUCCESS_COUNT.load(Ordering::Relaxed),
            tx_drops: TX_DROP_COUNT.load(Ordering::Relaxed),
            nic_rx_frames: 0,
            nic_tx_frames: 0,
            nic_irqs: 0,
            nic_rx_dropped: 0,
            nic_tx_dropped: 0,
        };
        if let NetDevice::Shared(device) = self {
            for queue in device.queues.iter() {
                // SAFETY: the header is a valid mapped region for the
                // lifetime of the shared device.
                let header = unsafe { &*queue.header };
                stats.nic_rx_frames += header.rx_packets.load(Ordering::Relaxed);
                stats.nic_tx_frames += header.tx_packets.load(Ordering::Relaxed);
                stats.nic_irqs += header.irq_count.load(Ordering::Relaxed);
                stats.nic_rx_dropped += header.rx_dropped.load(Ordering::Relaxed);
                stats.nic_tx_dropped += header.tx_dropped.load(Ordering::Relaxed);
            }
        }
        stats
    }
}

impl Device for NetDevice {
    type RxToken<'a> = NetRxToken;
    type TxToken<'a> = NetTxToken;

    fn receive(&mut self, _timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        match self {
            NetDevice::Shared(device) => device.receive_shared(),
            NetDevice::Legacy(_) => legacy_receive(),
        }
    }

    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        match self {
            NetDevice::Shared(device) => device.transmit_shared(),
            NetDevice::Legacy(_) => Some(NetTxToken::Legacy(LegacyTxToken)),
        }
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        // smoltcp expects the *medium* MTU here (Ethernet frame size); it
        // subtracts the 14-byte header to obtain the IP MTU (1500).
        caps.max_transmission_unit = MAX_FRAME_SIZE;
        caps.medium = Medium::Ethernet;
        caps.max_burst_size = Some(16);

        let features = match self {
            NetDevice::Shared(device) => device.features,
            NetDevice::Legacy(_) => 0,
        };
        if features & strat9_abi::net::features::CSUM_RX != 0 {
            // The NIC validates RX checksums and drops bad frames; smoltcp
            // must still compute TX checksums (`Checksum::Tx` = TX only).
            caps.checksum.ipv4 = Checksum::Tx;
            caps.checksum.tcp = Checksum::Tx;
            caps.checksum.udp = Checksum::Tx;
            caps.checksum.icmpv4 = Checksum::Tx;
            caps.checksum.icmpv6 = Checksum::Tx;
        }
        caps
    }
}

// ---------------------------------------------------------------------------
// Shared-memory backend
// ---------------------------------------------------------------------------

pub(crate) struct SharedQueue {
    pub qid: u16,
    pub header: *mut NetQueueHeader,
    pub tx_pending: Arc<AtomicBool>,
}

pub(crate) struct SharedNetDevice {
    dev_handle: u64,
    queues: alloc::vec::Vec<SharedQueue>,
    #[allow(dead_code)] // Retained shared-device metadata.
    mac: [u8; 6],
    features: u64,
    rr_rx: usize,
    rr_tx: usize,
}

// SAFETY: the shared header is only accessed through the ABI's single
// producer/consumer rings and atomics; `SharedNetDevice` is owned by the
// single strate-net poll thread.
unsafe impl Send for SharedNetDevice {}

impl SharedNetDevice {
    fn receive_shared(&mut self) -> Option<(NetRxToken, NetTxToken)> {
        let count = self.queues.len();
        if count == 0 {
            return None;
        }
        for offset in 0..count {
            let index = (self.rr_rx + offset) % count;
            // Allocate the TX token first: smoltcp uses it for immediate
            // replies (ACK, ICMP) and expects a writable buffer.
            let Some(tx) = self.transmit_for(index) else {
                continue;
            };
            let header = self.queues[index].header;
            // SAFETY: `header` is a valid mapped region; the RX ring has a
            // single consumer (this thread).
            let Some(desc) = (unsafe { (*header).rx_pop() }) else {
                continue;
            };
            let len = desc.len as usize;
            // The descriptor comes from shared memory: validate the slot and
            // length before forming a slice over the frame pool.
            if !limits::shared_rx_frame_ok(desc.slot, len, NET_POOL_SLOTS) {
                RX_ERR_COUNT.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            let ptr = unsafe { (*header).rx_slot(desc.slot) };
            RX_FRAME_COUNT.fetch_add(1, Ordering::Relaxed);
            self.rr_rx = (index + 1) % count;
            let token = NetRxToken::Shared(SharedRxToken {
                header,
                slot: desc.slot,
                ptr,
                len,
                released: false,
            });
            return Some((token, tx));
        }
        None
    }

    fn transmit_for(&self, index: usize) -> Option<NetTxToken> {
        let queue = self.queues.get(index)?;
        let slot = unsafe { (*queue.header).alloc_tx_slot() }?;
        let ptr = unsafe { (*queue.header).tx_slot(slot) };
        Some(NetTxToken::Shared(SharedTxToken {
            header: queue.header,
            slot,
            ptr,
            pending: queue.tx_pending.clone(),
            released: false,
        }))
    }

    fn transmit_shared(&mut self) -> Option<NetTxToken> {
        let count = self.queues.len();
        if count == 0 {
            return None;
        }
        for offset in 0..count {
            let index = (self.rr_tx + offset) % count;
            if let Some(token) = self.transmit_for(index) {
                self.rr_tx = (index + 1) % count;
                return Some(token);
            }
        }
        None
    }

    pub(crate) fn flush(&mut self) {
        for queue in self.queues.iter() {
            if queue.tx_pending.swap(false, Ordering::AcqRel) {
                if call::net_kick(self.dev_handle as usize, queue.qid as usize).is_err() {
                    // Keep the flag set so the next poll retries the doorbell.
                    queue.tx_pending.store(true, Ordering::Release);
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Legacy copy backend
// ---------------------------------------------------------------------------

pub(crate) struct LegacyNetDevice;

fn legacy_receive() -> Option<(NetRxToken, NetTxToken)> {
    let mut buf = [0u8; MAX_FRAME_SIZE];
    match net_recv(&mut buf) {
        Ok(n) if n > 0 => {
            let len = core::cmp::min(n, MAX_FRAME_SIZE);
            RX_FRAME_COUNT.fetch_add(1, Ordering::Relaxed);
            Some((
                NetRxToken::Legacy(LegacyRxToken { buf, len }),
                NetTxToken::Legacy(LegacyTxToken),
            ))
        }
        Err(e) => {
            RX_ERR_COUNT.fetch_add(1, Ordering::Relaxed);
            if e.to_errno() != 11 && RX_ERR_LOG_BUDGET.load(Ordering::Relaxed) > 0 {
                RX_ERR_LOG_BUDGET.fetch_sub(1, Ordering::Relaxed);
                log_errno("[strate-net] net_recv errno=", e);
            }
            None
        }
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Tokens
// ---------------------------------------------------------------------------

pub(crate) enum NetRxToken {
    Shared(SharedRxToken),
    Legacy(LegacyRxToken),
}

impl phy::RxToken for NetRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        match self {
            NetRxToken::Shared(token) => token.consume(f),
            NetRxToken::Legacy(token) => token.consume(f),
        }
    }
}

pub(crate) enum NetTxToken {
    Shared(SharedTxToken),
    Legacy(LegacyTxToken),
}

impl phy::TxToken for NetTxToken {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        match self {
            NetTxToken::Shared(token) => token.consume(len, f),
            NetTxToken::Legacy(token) => token.consume(len, f),
        }
    }
}

pub(crate) struct SharedRxToken {
    header: *mut NetQueueHeader,
    slot: u32,
    ptr: *mut u8,
    len: usize,
    released: bool,
}

impl SharedRxToken {
    fn consume<R, F>(mut self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        // SAFETY: the descriptor was popped from the RX ring and the slot is
        // owned by this consumer until `free_rx_slot`.
        let out = unsafe { f(core::slice::from_raw_parts(self.ptr, self.len)) };
        unsafe { (*self.header).free_rx_slot(self.slot) };
        self.released = true;
        out
    }
}

impl Drop for SharedRxToken {
    fn drop(&mut self) {
        if !self.released {
            // SAFETY: the slot is still owned by this token.
            unsafe { (*self.header).free_rx_slot(self.slot) };
        }
    }
}

pub(crate) struct SharedTxToken {
    header: *mut NetQueueHeader,
    slot: u32,
    ptr: *mut u8,
    pending: Arc<AtomicBool>,
    released: bool,
}

impl SharedTxToken {
    fn consume<R, F>(mut self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        if self.slot == u32::MAX || len > NET_FRAME_SIZE {
            if self.slot != u32::MAX {
                unsafe { (*self.header).free_tx_slot(self.slot) };
            }
            self.released = true;
            return f(&mut []);
        }
        // SAFETY: the slot was allocated for this token; the closure writes
        // at most `len` bytes into a `NET_FRAME_SIZE` slot.
        let out = unsafe { f(core::slice::from_raw_parts_mut(self.ptr, len)) };
        let desc = NetFrameDesc {
            slot: self.slot,
            len: len as u16,
            flags: strat9_abi::net::fd_flags::SOP
                | strat9_abi::net::fd_flags::EOP
                | strat9_abi::net::fd_flags::NEED_COMP,
            vlan: 0,
            rss: 0,
            reserved: 0,
        };
        // SAFETY: single TX producer (this thread).
        if unsafe { (*self.header).tx_push(desc) } {
            self.pending.store(true, Ordering::Release);
            TX_SUCCESS_COUNT.fetch_add(1, Ordering::Relaxed);
        } else {
            unsafe { (*self.header).free_tx_slot(self.slot) };
            TX_DROP_COUNT.fetch_add(1, Ordering::Relaxed);
        }
        self.released = true;
        out
    }
}

impl Drop for SharedTxToken {
    fn drop(&mut self) {
        if !self.released && self.slot != u32::MAX {
            // SAFETY: the slot is still owned by this token.
            unsafe { (*self.header).free_tx_slot(self.slot) };
        }
    }
}

pub(crate) struct LegacyRxToken {
    buf: [u8; MAX_FRAME_SIZE],
    len: usize,
}

impl phy::RxToken for LegacyRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.buf[..self.len])
    }
}

pub(crate) struct LegacyTxToken;

impl phy::TxToken for LegacyTxToken {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        if len > MAX_FRAME_SIZE {
            log("[strate-net] TX frame too large\n");
            return f(&mut []);
        }

        let mut buf = [0u8; MAX_FRAME_SIZE];
        let ret = f(&mut buf[..len]);
        let mut last_err = None;
        for attempt in 0..NET_SEND_RETRY_LIMIT {
            match net_send(&buf[..len]) {
                Ok(_) => {
                    TX_SUCCESS_COUNT.fetch_add(1, Ordering::Relaxed);
                    last_err = None;
                    break;
                }
                Err(e @ (Error::Again | Error::QueueFull)) => {
                    last_err = Some(e);
                    let _ = proc_yield();
                }
                Err(e @ Error::IoError) if attempt + 1 < NET_SEND_RETRY_LIMIT => {
                    last_err = Some(e);
                    sleep_micros(50);
                }
                Err(e) => {
                    last_err = Some(e);
                    break;
                }
            }
        }

        if let Some(e) = last_err {
            TX_DROP_COUNT.fetch_add(1, Ordering::Relaxed);
            if TX_ERR_LOG_BUDGET.load(Ordering::Relaxed) > 0 {
                TX_ERR_LOG_BUDGET.fetch_sub(1, Ordering::Relaxed);
                log_errno("[strate-net] net_send errno=", e);
            }
        }

        ret
    }
}
