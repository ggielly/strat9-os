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

#[cfg(test)]
extern crate std;

use core::ptr;
use intel_ethernet::{
    ctrl, eerd, int_bits, rctl, regs, rx_errors, rx_status, tctl, tx_status, LegacyRxDesc,
    LegacyTxDesc,
};
use net_core::NetError;
use nic_buffers::{DmaAllocator, DmaRegion};
use nic_queues::{RxDescriptor, RxRing, TxDescriptor, TxRing};

pub const NUM_RX: usize = 128;
pub const NUM_TX: usize = 128;
pub const RX_BUF_SIZE: usize = 4096;
/// Update the RX tail in batches instead of once per packet.
const RX_REFILL_BATCH: usize = 8;

const RESET_MAX_POLLS: u32 = 200_000;
const EEPROM_MAX_POLLS: u32 = 50_000;

/// Watchdog timeout in successful TX completions. If no TX completes
/// within this many transmit attempts the link is considered stalled.
const WATCHDOG_TX_THRESHOLD: u64 = 10_000;

/// Upper bound on spin iterations waiting for a TX completion.
const TX_WAIT_MAX_SPINS: u32 = 1_000_000;

fn dma_valid(region: &DmaRegion, size: usize) -> bool {
    !region.is_null() && region.size >= size && region.device_addr() != 0
}

fn alloc_dma_checked(alloc: &dyn DmaAllocator, size: usize) -> Result<DmaRegion, NetError> {
    let region = alloc.alloc_dma(size).map_err(|_| NetError::NotReady)?;
    if !dma_valid(&region, size) {
        if !region.is_null() {
            // SAFETY: it was just returned by this allocator and is not used.
            unsafe { alloc.free_dma(region) };
        }
        return Err(NetError::NotReady);
    }
    Ok(region)
}

fn free_regions(alloc: &dyn DmaAllocator, regions: &[DmaRegion]) {
    for region in regions {
        if !region.is_null() {
            // SAFETY: every non-ZERO entry here came from `alloc` and has not
            // been freed yet.
            unsafe { alloc.free_dma(*region) };
        }
    }
}

fn align_ok<T>(region: &DmaRegion) -> bool {
    (region.virt as usize) % core::mem::align_of::<T>() == 0
}

pub const E1000_DEVICE_IDS: &[u16] = &[0x100E, 0x100F, 0x10D3, 0x153A, 0x1539];
pub const INTEL_VENDOR: u16 = 0x8086;

/// Hardware statistics maintained by the driver.
pub struct E1000Stats {
    pub rx_ok: u64,
    pub rx_errors: u64,
    pub rx_crc_errors: u64,
    pub rx_length_errors: u64,
    pub tx_ok: u64,
    pub tx_errors: u64,
    pub tx_dropped: u64,
    pub tx_late_collision: u64,
    pub tx_underrun: u64,
    pub watchdog_resets: u64,
}

impl E1000Stats {
    const fn new() -> Self {
        Self {
            rx_ok: 0,
            rx_errors: 0,
            rx_crc_errors: 0,
            rx_length_errors: 0,
            tx_ok: 0,
            tx_errors: 0,
            tx_dropped: 0,
            tx_late_collision: 0,
            tx_underrun: 0,
            watchdog_resets: 0,
        }
    }
}

pub struct E1000Nic {
    mmio: u64,
    rx: RxRing<LegacyRxDesc>,
    rx_bufs: [DmaRegion; NUM_RX],
    rx_ring_phys: u64,
    tx: TxRing<LegacyTxDesc>,
    tx_bufs: [DmaRegion; NUM_TX],
    tx_ring_phys: u64,
    mac: [u8; 6],
    link_up: bool,
    stats: E1000Stats,
    tx_since_last_reclaim: u64,
    /// Last known TDH value for watchdog stall detection.
    last_tdh: usize,
    /// Number of RX descriptors recycled since the last RDT write.
    rx_refill: usize,
    /// Next submitted TX slot the software still owns (not reclaimed).
    tx_clean: usize,
    /// Number of submitted-but-unreclaimed TX descriptors.
    tx_pending: usize,
}

// SAFETY: E1000Nic owns its MMIO region and DMA buffers. It is safe to send
// across threads as long as only one thread accesses the hardware at a time.
unsafe impl Send for E1000Nic {}

#[inline]
unsafe fn rd(base: u64, reg: usize) -> u32 {
    ptr::read_volatile((base + reg as u64) as *const u32)
}

#[inline]
unsafe fn wr(base: u64, reg: usize, val: u32) {
    ptr::write_volatile((base + reg as u64) as *mut u32, val)
}

impl E1000Nic {
    pub fn init(mmio_base: u64, alloc: &dyn DmaAllocator) -> Result<Self, NetError> {
        unsafe {
            // --- Reset ---
            let c = rd(mmio_base, regs::CTRL);
            log::trace!("e1000: assert CTRL.RST (ctrl={:#x})", c);
            wr(mmio_base, regs::CTRL, c | ctrl::RST);
            let mut reset_done = false;
            for poll in 0..RESET_MAX_POLLS {
                let ctrl = rd(mmio_base, regs::CTRL);
                if ctrl & ctrl::RST == 0 {
                    log::trace!(
                        "e1000: reset complete after {} polls (ctrl={:#x})",
                        poll + 1,
                        ctrl
                    );
                    reset_done = true;
                    break;
                }
                core::hint::spin_loop();
            }
            if !reset_done {
                log::warn!(
                    "e1000: reset timeout after {} CTRL polls (RST never cleared)",
                    RESET_MAX_POLLS
                );
                return Err(NetError::NotReady);
            }

            // Disable interrupts during setup
            wr(mmio_base, regs::IMC, 0xFFFF_FFFF);
            let _ = rd(mmio_base, regs::ICR);

            // --- MAC address ---
            log::trace!("e1000: read MAC");
            let mac = Self::read_mac(mmio_base)?;
            log::trace!(
                "e1000: MAC {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                mac[0],
                mac[1],
                mac[2],
                mac[3],
                mac[4],
                mac[5]
            );

            // Program the unicast receive filter explicitly. A software reset
            // (CTRL.RST above) does not reliably reload RAL0/RAH0 from the NVM
            // on real PCH/LOM parts (I217/I218/I219, e1000e); only QEMU's 82540
            // does. Left empty, the Address-Valid bit stays 0, so the NIC honours
            // only RCTL.BAM (broadcast): DHCP succeeds while every unicast frame
            // (ARP replies, ICMP echo, TCP) is silently dropped and the host is
            // unreachable. Writing the station MAC with AV set fixes bare metal.
            const RAH_AV: u32 = 1 << 31; // Address Valid
            let ral = u32::from(mac[0])
                | (u32::from(mac[1]) << 8)
                | (u32::from(mac[2]) << 16)
                | (u32::from(mac[3]) << 24);
            let rah = u32::from(mac[4]) | (u32::from(mac[5]) << 8) | RAH_AV;
            wr(mmio_base, regs::RAL0, ral);
            wr(mmio_base, regs::RAH0, rah);

            // NOTE: VET (0x0008) and VFTA (0x5200+) writes are intentionally
            // skipped. On the 82540EM, offset 0x0008 is the read-only STATUS
            // register : writing VET there triggers a VERIFY assertion in
            // VMware's e1000 emulation. The VFTA loop writes 128 entries to
            // register space that VMware's 82540EM model does not implement.
            // These are cosmetic (802.1Q is not used) so they are safe to omit.
            // TODO: re-enable with per-hypervisor detection when VLAN support
            // is needed.

            // --- RX ring ---
            const RX_RING_BYTES: usize = NUM_RX * core::mem::size_of::<LegacyRxDesc>();
            const TX_RING_BYTES: usize = NUM_TX * core::mem::size_of::<LegacyTxDesc>();

            let rx_ring_region = alloc_dma_checked(alloc, RX_RING_BYTES)?;
            if !align_ok::<LegacyRxDesc>(&rx_ring_region) {
                free_regions(alloc, &[rx_ring_region]);
                return Err(NetError::NotReady);
            }
            ptr::write_bytes(rx_ring_region.virt, 0, RX_RING_BYTES);
            core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
            let rx_descs = rx_ring_region.virt as *mut LegacyRxDesc;

            let mut rx_bufs = [DmaRegion::ZERO; NUM_RX];
            for i in 0..NUM_RX {
                let buf = match alloc_dma_checked(alloc, RX_BUF_SIZE) {
                    Ok(b) => b,
                    Err(e) => {
                        free_regions(alloc, &rx_bufs[..i]);
                        free_regions(alloc, &[rx_ring_region]);
                        return Err(e);
                    }
                };
                ptr::write_bytes(buf.virt, 0, RX_BUF_SIZE);
                rx_bufs[i] = buf;
            }
            core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);

            wr(mmio_base, regs::RDBAL, rx_ring_region.device_addr() as u32);
            wr(
                mmio_base,
                regs::RDBAH,
                (rx_ring_region.device_addr() >> 32) as u32,
            );
            wr(mmio_base, regs::RDLEN, RX_RING_BYTES as u32);
            wr(mmio_base, regs::RDH, 0);
            wr(mmio_base, regs::RDT, (NUM_RX - 1) as u32);

            let mut rx = RxRing::new(rx_descs, NUM_RX);
            for (i, buf) in rx_bufs.iter().enumerate() {
                rx.setup_desc(i, buf.device_addr());
            }

            // --- TX ring ---
            let tx_ring_region = match alloc_dma_checked(alloc, TX_RING_BYTES) {
                Ok(r) => r,
                Err(e) => {
                    free_regions(alloc, &rx_bufs);
                    free_regions(alloc, &[rx_ring_region]);
                    return Err(e);
                }
            };
            if !align_ok::<LegacyTxDesc>(&tx_ring_region) {
                free_regions(alloc, &rx_bufs);
                free_regions(alloc, &[rx_ring_region, tx_ring_region]);
                return Err(NetError::NotReady);
            }
            ptr::write_bytes(tx_ring_region.virt, 0, TX_RING_BYTES);
            core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
            let tx_descs = tx_ring_region.virt as *mut LegacyTxDesc;

            wr(mmio_base, regs::TDBAL, tx_ring_region.device_addr() as u32);
            wr(
                mmio_base,
                regs::TDBAH,
                (tx_ring_region.device_addr() >> 32) as u32,
            );
            wr(mmio_base, regs::TDLEN, TX_RING_BYTES as u32);
            wr(mmio_base, regs::TDH, 0);
            wr(mmio_base, regs::TDT, 0);

            // Pre-allocate TX buffer pool (avoid per-packet DMA alloc).
            let mut tx_bufs = [DmaRegion::ZERO; NUM_TX];
            for i in 0..NUM_TX {
                let buf = match alloc_dma_checked(alloc, net_core::MTU) {
                    Ok(b) => b,
                    Err(e) => {
                        free_regions(alloc, &tx_bufs[..i]);
                        free_regions(alloc, &rx_bufs);
                        free_regions(alloc, &[rx_ring_region, tx_ring_region]);
                        return Err(e);
                    }
                };
                ptr::write_bytes(buf.virt, 0, net_core::MTU);
                tx_bufs[i] = buf;
            }
            core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
            let tx = TxRing::new(tx_descs, NUM_TX);

            // Enable TX
            wr(
                mmio_base,
                regs::TCTL,
                tctl::EN | tctl::PSP | (0x10 << tctl::CT_SHIFT) | (0x40 << tctl::COLD_SHIFT),
            );

            // --- RX control: BSIZE_4096 (BSEX=1, BSIZE=10 => 4096 bytes) ---
            // RX_BUF_SIZE is 4096; the hardware must match.
            wr(
                mmio_base,
                regs::RCTL,
                rctl::EN | rctl::BAM | rctl::BSIZE_4096 | rctl::SECRC,
            );

            // --- Link up + interrupts ---
            let c = rd(mmio_base, regs::CTRL);
            wr(mmio_base, regs::CTRL, c | ctrl::SLU);

            // --- Interrupt coalescing ---
            // ITR    = 1950 =>  approx. 2000 irq/s max (1950 × 256 ns ≈ 500 µs between IRQs).
            // RDTR   = 0 => fire interrupt after first packet (baseline)
            // RADV   = 128 => absolute timer: force an interrupt after 128 µs even
            //                if no new packets arrive (keeps latency bounded).
            // TIDV   = 0 => transmit: fire on first descriptor writeback
            // TADV   = 64 => absolute timer: flush TX interrupts after 64 µs.
            //
            // ITR uses 256 ns units on 8254x; on e1000e/I210 the same register
            // uses 1024 ns units : the value still provides adequate coalescing.
            //
            // 488 × 256 ns ≈ 125 µs => approx 8 000 irq/s max.  Low enough to keep the
            // CPU from being swamped under heavy load, high enough for interactive
            // responsiveness (sub-ms ping).
            wr(mmio_base, regs::ITR, 488);
            wr(mmio_base, regs::RDTR, 0);
            wr(mmio_base, regs::RADV, 128);
            wr(mmio_base, regs::TIDV, 0);
            wr(mmio_base, regs::TADV, 64);

            wr(
                mmio_base,
                regs::IMS,
                int_bits::RXT0
                    | int_bits::LSC
                    | int_bits::RXDMT0
                    | int_bits::RXO
                    | int_bits::TXDW
                    | int_bits::TXQE,
            );
            let status = rd(mmio_base, regs::STATUS);
            let link_up = (status & 0x02) != 0;

            Ok(Self {
                mmio: mmio_base,
                rx,
                rx_bufs,
                rx_ring_phys: rx_ring_region.device_addr(),
                tx,
                tx_bufs,
                tx_ring_phys: tx_ring_region.device_addr(),
                mac,
                link_up,
                stats: E1000Stats::new(),
                tx_since_last_reclaim: 0,
                last_tdh: 0,
                rx_refill: 0,
                tx_clean: 0,
                tx_pending: 0,
            })
        }
    }

    pub fn mac_address(&self) -> [u8; 6] {
        self.mac
    }

    pub fn link_up(&self) -> bool {
        self.link_up
    }

    pub fn check_link(&mut self) -> bool {
        unsafe {
            let status = rd(self.mmio, regs::STATUS);
            self.link_up = (status & 0x02) != 0;
        }
        self.link_up
    }

    pub fn stats(&self) -> &E1000Stats {
        &self.stats
    }

    /// Recycle an RX descriptor: clear status, restore buffer address, and
    /// periodically publish the new tail.  Writing RDT on every packet is a
    /// costly MMIO round trip; batching keeps the ring full without stalling
    /// the device (128 descriptors, batch of 8).
    fn recycle_rx_desc(&mut self, idx: usize) {
        let buf_addr = self.rx_bufs[idx].device_addr();
        {
            let mut desc = self.rx.desc_mut(idx);
            desc.clear_status();
            desc.set_buffer_addr(buf_addr);
        }
        let new_tail = self.rx.advance();
        self.rx_refill += 1;
        if self.rx_refill >= RX_REFILL_BATCH || new_tail == 0 {
            self.rx_refill = 0;
            unsafe {
                wr(self.mmio, regs::RDT, new_tail as u32);
            }
        }
    }

    pub fn receive(&mut self, buf: &mut [u8]) -> Result<usize, NetError> {
        if !self.link_up {
            return Err(NetError::LinkDown);
        }

        let (idx, pkt_len) = self.rx.poll().ok_or(NetError::NoPacket)?;

        // --- RX error checking ---
        let desc = self.rx.load(idx);
        let err = desc.errors;
        let st = desc.status;

        if (err & rx_errors::CE) != 0 {
            log::warn!("e1000: RX CRC error on descriptor {}", idx);
            self.recycle_rx_desc(idx);
            self.stats.rx_crc_errors += 1;
            self.stats.rx_errors += 1;
            return Err(NetError::NoPacket);
        }
        if (err & rx_errors::SE) != 0 {
            log::warn!("e1000: RX symbol error on descriptor {}", idx);
            self.recycle_rx_desc(idx);
            self.stats.rx_errors += 1;
            return Err(NetError::NoPacket);
        }
        if (err & rx_errors::TCPE) != 0 {
            log::trace!("e1000: RX TCP/UDP checksum error on descriptor {}", idx);
            self.recycle_rx_desc(idx);
            self.stats.rx_errors += 1;
            return Err(NetError::NoPacket);
        }
        if (err & rx_errors::IPE) != 0 {
            log::trace!("e1000: RX IP checksum error on descriptor {}", idx);
            self.recycle_rx_desc(idx);
            self.stats.rx_errors += 1;
            return Err(NetError::NoPacket);
        }
        if (err & (rx_errors::SEQ_ERR | rx_errors::CXE | rx_errors::RXE)) != 0 {
            log::warn!(
                "e1000: RX sequence/data error ({:#x}) on descriptor {}",
                err,
                idx
            );
            self.recycle_rx_desc(idx);
            self.stats.rx_length_errors += 1;
            self.stats.rx_errors += 1;
            return Err(NetError::NoPacket);
        }
        if (err
            & !(rx_errors::CE
                | rx_errors::SE
                | rx_errors::SEQ_ERR
                | rx_errors::CXE
                | rx_errors::RXE
                | rx_errors::TCPE
                | rx_errors::IPE))
            != 0
        {
            log::warn!(
                "e1000: RX reserved error bits ({:#x}) descriptor {}",
                err,
                idx
            );
            self.recycle_rx_desc(idx);
            self.stats.rx_errors += 1;
            return Err(NetError::NoPacket);
        }
        if (st & rx_status::EOP) == 0 {
            log::warn!(
                "e1000: RX descriptor {} missing EOP : fragment dropped",
                idx
            );
            self.recycle_rx_desc(idx);
            self.stats.rx_length_errors += 1;
            self.stats.rx_errors += 1;
            return Err(NetError::NoPacket);
        }

        // pkt_len comes from the DMA descriptor, i.e. from the device.
        // A buggy or hostile device reporting a length larger than the RX
        // buffer would make the copy below read past the DMA allocation
        // (heap info-leak). Drop oversized descriptors outright rather than
        // forwarding a truncated frame.
        let len = pkt_len as usize;
        if len > RX_BUF_SIZE {
            log::warn!(
                "e1000: RX descriptor {} reports oversized length {}",
                idx,
                len
            );
            self.recycle_rx_desc(idx);
            self.stats.rx_length_errors += 1;
            self.stats.rx_errors += 1;
            return Err(NetError::NoPacket);
        }
        if buf.len() < len {
            self.recycle_rx_desc(idx);
            return Err(NetError::BufferTooSmall);
        }

        unsafe {
            ptr::copy_nonoverlapping(self.rx_bufs[idx].virt, buf.as_mut_ptr(), len);
        }

        self.recycle_rx_desc(idx);
        self.stats.rx_ok += 1;
        Ok(len)
    }

    pub fn transmit(&mut self, buf: &[u8]) -> Result<(), NetError> {
        if !self.link_up {
            return Err(NetError::LinkDown);
        }

        if buf.len() > net_core::MTU {
            return Err(NetError::BufferTooSmall);
        }

        let idx = self.tx.tail();

        // Reclaim completed TX buffers before checking fullness.
        self.reclaim_completed_tx_buffers();

        if self.tx_pending >= NUM_TX {
            self.stats.tx_dropped += 1;
            return Err(NetError::TxQueueFull);
        }

        // Check if slot is still busy after reclaim.
        let slot = self.tx.load(idx);
        if slot.cmd != 0 && !self.tx.is_done(idx) {
            self.stats.tx_dropped += 1;
            return Err(NetError::TxQueueFull);
        }

        // Copy into the pre-allocated TX buffer pool slot.
        unsafe {
            ptr::copy_nonoverlapping(buf.as_ptr(), self.tx_bufs[idx].virt, buf.len());
        }

        let _submitted = self
            .tx
            .submit(self.tx_bufs[idx].device_addr(), buf.len() as u16);
        self.tx_pending += 1;
        unsafe {
            wr(self.mmio, regs::TDT, self.tx.tail() as u32);
        }

        self.tx_since_last_reclaim = self.tx_since_last_reclaim.saturating_add(1);
        self.stats.tx_ok += 1;
        Ok(())
    }

    /// Reclaim TX descriptors that the hardware has completed (DD bit set).
    /// No per-packet DMA free is needed because the buffer pool is
    /// pre-allocated; we only reset the descriptor for reuse.
    fn reclaim_completed_tx_buffers(&mut self) {
        let mut reclaimed = false;
        while self.tx_pending > 0 {
            let idx = self.tx_clean;
            if !self.tx.is_done(idx) {
                break;
            }
            let st = self.tx.load(idx).status;
            if (st & tx_status::LC) != 0 {
                log::warn!("e1000: TX late collision at descriptor {}", idx);
                self.stats.tx_late_collision += 1;
                self.stats.tx_errors += 1;
            }
            if (st & tx_status::TU) != 0 {
                log::warn!("e1000: TX underrun at descriptor {}", idx);
                self.stats.tx_underrun += 1;
                self.stats.tx_errors += 1;
            }
            if (st & tx_status::EC) != 0 {
                log::warn!("e1000: TX excess collisions at descriptor {}", idx);
                self.stats.tx_errors += 1;
            }
            // Reset the descriptor for reuse.
            {
                let mut desc = self.tx.desc_mut(idx);
                desc.clear();
            }
            self.tx_clean = (idx + 1) % NUM_TX;
            self.tx_pending -= 1;
            reclaimed = true;
        }
        if reclaimed {
            self.tx_since_last_reclaim = 0;
        }
    }

    /// Non-blocking: check if the last submitted TX has completed.
    pub fn is_transmit_complete(&self) -> bool {
        if self.tx_pending == 0 {
            return true;
        }
        let last = (self.tx.tail() + NUM_TX - 1) % NUM_TX;
        self.tx.is_done(last)
    }

    /// Blocking spin until the last TX completes (bounded to avoid hanging
    /// the caller forever on a wedged device).
    pub fn wait_for_transmit(&self) {
        for _ in 0..TX_WAIT_MAX_SPINS {
            if self.is_transmit_complete() {
                return;
            }
            core::hint::spin_loop();
        }
    }

    pub fn tx_is_done(&self, idx: usize) -> bool {
        self.tx.is_done(idx % NUM_TX)
    }

    /// Process a hardware interrupt.  Returns the raw ICR value so the
    /// kernel adapter can decide what to do (e.g. wake a receive task).
    pub fn handle_interrupt(&mut self) -> u32 {
        let icr = unsafe { rd(self.mmio, regs::ICR) };

        if (icr & int_bits::LSC) != 0 {
            let status = unsafe { rd(self.mmio, regs::STATUS) };
            let was_up = self.link_up;
            self.link_up = (status & 0x02) != 0;
            if was_up != self.link_up {
                log::info!("e1000: link {}", if self.link_up { "up" } else { "down" });
            }
        }

        if (icr & (int_bits::RXT0 | int_bits::RXDMT0 | int_bits::RXO)) != 0 {
            log::trace!("e1000: RX interrupt (icr={:#x})", icr);
        }

        if (icr & int_bits::TXDW) != 0 {
            self.reclaim_completed_tx_buffers();
            log::trace!("e1000: TX descriptor writeback");
        }

        if (icr & int_bits::TXQE) != 0 {
            log::trace!("e1000: TX queue empty");
        }

        if (icr & int_bits::RXO) != 0 {
            log::warn!("e1000: RX overflow : descriptor ring full");
        }

        icr
    }

    /// Watchdog check: called periodically (e.g. from timer IRQ) to detect
    /// and recover from a stalled link.  Returns `true` if a reset was
    /// performed.
    ///
    /// Stall detection logic:
    ///   - If `tx_since_last_reclaim` exceeds `WATCHDOG_TX_THRESHOLD` the
    ///     software has been submitting without any reclaim happening.
    ///   - If TDH (hardware head) == `last_tdh` => the hardware has not
    ///     advanced => stall => reset.
    ///   - If TDH advanced => update `last_tdh` and reset counter (progress).
    ///   - If TDH == tail (ring empty) => normal idle => reset counter.
    pub fn watchdog_tick(&mut self, alloc: &dyn DmaAllocator) -> bool {
        if self.tx_since_last_reclaim < WATCHDOG_TX_THRESHOLD {
            return false;
        }

        let tdh = unsafe { rd(self.mmio, regs::TDH) } as usize;
        let tail = self.tx.tail();

        if tdh != tail {
            // Descriptors are in-flight : check if head has moved.
            if tdh == self.last_tdh {
                log::warn!(
                    "e1000: watchdog : TX stalled (TDH={} TDT={} last_tdh={}), resetting",
                    tdh,
                    tail,
                    self.last_tdh
                );
                self.reinit_hardware(alloc);
                self.stats.watchdog_resets += 1;
                return true;
            }
            // Head advanced: record new position, reset counter.
            self.last_tdh = tdh;
            self.tx_since_last_reclaim = 0;
        } else {
            // Ring empty : normal idle.
            self.tx_since_last_reclaim = 0;
        }
        false
    }

    /// Stop RX/TX and mask interrupts.  Safe to call before reset/hot-unplug.
    pub fn quiesce(&mut self) {
        unsafe {
            wr(self.mmio, regs::IMC, 0xFFFF_FFFF);
            let _ = rd(self.mmio, regs::ICR);
            wr(self.mmio, regs::RCTL, 0);
            wr(self.mmio, regs::TCTL, 0);
        }
        self.link_up = false;
    }

    /// Reset the controller and re-point the existing rings.
    pub fn reset(&mut self, alloc: &dyn DmaAllocator) {
        self.reinit_hardware(alloc);
    }

    /// Re-initialise hardware without tearing down the DMA rings.  Used by
    /// the watchdog and by the hotplug resume path.
    pub fn reinit_hardware(&mut self, _alloc: &dyn DmaAllocator) {
        unsafe {
            // Mask all interrupts while we re-init.
            wr(self.mmio, regs::IMC, 0xFFFF_FFFF);
            let _ = rd(self.mmio, regs::ICR);

            // Soft-reset the controller.
            let c = rd(self.mmio, regs::CTRL);
            wr(self.mmio, regs::CTRL, c | ctrl::RST);
            for _ in 0..RESET_MAX_POLLS {
                if rd(self.mmio, regs::CTRL) & ctrl::RST == 0 {
                    break;
                }
                core::hint::spin_loop();
            }

            // Re-point the rings using the stored physical addresses.
            // A software reset does not reliably reload RAL0/RAH0 from NVM,
            // so restore the unicast filter explicitly as in `init`.
            const RAH_AV: u32 = 1 << 31;
            let mac = self.mac;
            let ral = u32::from(mac[0])
                | (u32::from(mac[1]) << 8)
                | (u32::from(mac[2]) << 16)
                | (u32::from(mac[3]) << 24);
            let rah = u32::from(mac[4]) | (u32::from(mac[5]) << 8) | RAH_AV;
            wr(self.mmio, regs::RAL0, ral);
            wr(self.mmio, regs::RAH0, rah);

            // Reset software ring state so tail indices, descriptor statuses
            // and hardware heads restart together at slot 0.
            self.rx.reset();
            for i in 0..NUM_RX {
                let addr = self.rx_bufs[i].device_addr();
                self.rx.setup_desc(i, addr);
            }
            self.tx.reset();
            self.tx_clean = 0;
            self.tx_pending = 0;
            core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);

            wr(self.mmio, regs::RDBAL, self.rx_ring_phys as u32);
            wr(self.mmio, regs::RDBAH, (self.rx_ring_phys >> 32) as u32);
            wr(
                self.mmio,
                regs::RDLEN,
                (NUM_RX * core::mem::size_of::<LegacyRxDesc>()) as u32,
            );
            wr(self.mmio, regs::RDH, 0);
            wr(self.mmio, regs::RDT, (NUM_RX - 1) as u32);

            wr(self.mmio, regs::TDBAL, self.tx_ring_phys as u32);
            wr(self.mmio, regs::TDBAH, (self.tx_ring_phys >> 32) as u32);
            wr(
                self.mmio,
                regs::TDLEN,
                (NUM_TX * core::mem::size_of::<LegacyTxDesc>()) as u32,
            );
            wr(self.mmio, regs::TDH, 0);
            wr(self.mmio, regs::TDT, 0);

            // Re-enable interrupts.
            wr(
                self.mmio,
                regs::IMS,
                int_bits::RXT0
                    | int_bits::LSC
                    | int_bits::RXDMT0
                    | int_bits::RXO
                    | int_bits::TXDW
                    | int_bits::TXQE,
            );

            // Force link up.
            let c = rd(self.mmio, regs::CTRL);
            wr(self.mmio, regs::CTRL, c | ctrl::SLU);

            // Reconfigure RX: BSIZE_4096.
            wr(
                self.mmio,
                regs::RCTL,
                rctl::EN | rctl::BAM | rctl::BSIZE_4096 | rctl::SECRC,
            );

            // Reconfigure TX.
            wr(
                self.mmio,
                regs::TCTL,
                tctl::EN | tctl::PSP | (0x10 << tctl::CT_SHIFT) | (0x40 << tctl::COLD_SHIFT),
            );

            // Reconfigure interrupt coalescing.
            wr(self.mmio, regs::ITR, 488);
            wr(self.mmio, regs::RDTR, 0);
            wr(self.mmio, regs::RADV, 128);
            wr(self.mmio, regs::TIDV, 0);
            wr(self.mmio, regs::TADV, 64);
        }

        self.tx_since_last_reclaim = 0;
        self.last_tdh = 0;
        self.rx_refill = 0;
        self.check_link();
    }

    unsafe fn read_mac(base: u64) -> Result<[u8; 6], NetError> {
        let ral = rd(base, regs::RAL0);
        let rah = rd(base, regs::RAH0);
        log::trace!("e1000: RAL0={:#x} RAH0={:#x}", ral, rah);

        if ral != 0 || rah != 0 {
            return Ok([
                (ral) as u8,
                (ral >> 8) as u8,
                (ral >> 16) as u8,
                (ral >> 24) as u8,
                (rah) as u8,
                (rah >> 8) as u8,
            ]);
        }

        log::trace!("e1000: RAL/RAH empty : reading MAC words from EEPROM");
        let mut mac = [0u8; 6];
        for i in 0u32..3 {
            let w = Self::eeprom_read(base, i as u8)?;
            mac[(i * 2) as usize] = w as u8;
            mac[(i * 2 + 1) as usize] = (w >> 8) as u8;
        }
        if mac == [0; 6] || mac == [0xFF; 6] {
            return Err(NetError::NotReady);
        }
        Ok(mac)
    }

    unsafe fn eeprom_read(base: u64, addr: u8) -> Result<u16, NetError> {
        log::trace!("e1000: EEPROM read addr={}", addr);
        wr(
            base,
            regs::EERD,
            eerd::START | ((addr as u32) << eerd::ADDR_SHIFT),
        );
        for poll in 0..EEPROM_MAX_POLLS {
            let v = rd(base, regs::EERD);
            if v & eerd::DONE != 0 {
                let data = ((v >> eerd::DATA_SHIFT) & 0xFFFF) as u16;
                log::trace!(
                    "e1000: EEPROM addr={} ok after {} polls data={:#x}",
                    addr,
                    poll + 1,
                    data
                );
                return Ok(data);
            }
            core::hint::spin_loop();
        }
        log::warn!(
            "e1000: EEPROM addr={} timeout after {} EERD polls",
            addr,
            EEPROM_MAX_POLLS
        );
        Err(NetError::NotReady)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{boxed::Box, vec};

    fn make_nic() -> E1000Nic {
        let regs = Box::leak(vec![0u32; 0x4000 / 4].into_boxed_slice());
        let mmio = regs.as_mut_ptr() as u64;

        let rx_desc_mem = Box::leak(vec![LegacyRxDesc::default(); NUM_RX].into_boxed_slice());
        let tx_desc_mem = Box::leak(vec![LegacyTxDesc::default(); NUM_TX].into_boxed_slice());

        let rx_mem = Box::leak(vec![0u8; NUM_RX * RX_BUF_SIZE].into_boxed_slice());
        let rx_base = rx_mem.as_mut_ptr();
        let mut rx_bufs = [DmaRegion::ZERO; NUM_RX];
        for (i, slot) in rx_bufs.iter_mut().enumerate() {
            *slot = DmaRegion {
                phys: 0x1000_0000 + (i * RX_BUF_SIZE) as u64,
                iova: 0,
                domain_id: 0,
                virt: unsafe { rx_base.add(i * RX_BUF_SIZE) },
                size: RX_BUF_SIZE,
            };
        }

        let tx_mem = Box::leak(vec![0u8; NUM_TX * net_core::MTU].into_boxed_slice());
        let tx_base = tx_mem.as_mut_ptr();
        let mut tx_bufs = [DmaRegion::ZERO; NUM_TX];
        for (i, slot) in tx_bufs.iter_mut().enumerate() {
            *slot = DmaRegion {
                phys: 0x2000_0000 + (i * net_core::MTU) as u64,
                iova: 0,
                domain_id: 0,
                virt: unsafe { tx_base.add(i * net_core::MTU) },
                size: net_core::MTU,
            };
        }

        let mut rx = unsafe { RxRing::new(rx_desc_mem.as_mut_ptr(), NUM_RX) };
        for (i, buf) in rx_bufs.iter().enumerate() {
            rx.setup_desc(i, buf.device_addr());
        }
        let tx = unsafe { TxRing::new(tx_desc_mem.as_mut_ptr(), NUM_TX) };

        E1000Nic {
            mmio,
            rx,
            rx_bufs,
            rx_ring_phys: 0x3000_0000,
            tx,
            tx_bufs,
            tx_ring_phys: 0x3000_1000,
            mac: [0x02, 0, 0, 0, 0, 1],
            link_up: true,
            stats: E1000Stats::new(),
            tx_since_last_reclaim: 0,
            last_tdh: 0,
            rx_refill: 0,
            tx_clean: 0,
            tx_pending: 0,
        }
    }

    fn set_rx_desc(nic: &mut E1000Nic, length: u16, status: u8, errors: u8) {
        let mut d = nic.rx.desc_mut(0);
        d.addr = nic.rx_bufs[0].device_addr();
        d.length = length;
        d.status = status;
        d.errors = errors;
    }

    #[test]
    fn receive_copies_valid_frame_and_recycles() {
        let mut nic = make_nic();
        let payload = [0x5Au8; 42];
        unsafe {
            ptr::copy_nonoverlapping(payload.as_ptr(), nic.rx_bufs[0].virt, payload.len());
        }
        set_rx_desc(
            &mut nic,
            payload.len() as u16,
            rx_status::DD | rx_status::EOP,
            0,
        );
        let mut out = [0u8; 64];
        assert_eq!(nic.receive(&mut out), Ok(payload.len()));
        assert_eq!(&out[..payload.len()], &payload);
        assert_eq!(nic.stats.rx_ok, 1);
        assert_eq!(nic.rx.tail(), 0);
        assert!(!nic.rx.load(0).is_done());
    }

    #[test]
    fn receive_drops_rx_data_error_descriptors() {
        let mut nic = make_nic();
        set_rx_desc(
            &mut nic,
            RX_BUF_SIZE as u16,
            rx_status::DD | rx_status::EOP,
            rx_errors::RXE,
        );
        let mut out = [0u8; 64];
        assert_eq!(nic.receive(&mut out), Err(NetError::NoPacket));
        assert_eq!(nic.stats.rx_errors, 1);
        assert_eq!(nic.stats.rx_length_errors, 1);
        assert!(!nic.rx.load(0).is_done());
    }

    #[test]
    fn receive_drops_oversized_descriptor_length() {
        let mut nic = make_nic();
        set_rx_desc(
            &mut nic,
            (RX_BUF_SIZE + 1) as u16,
            rx_status::DD | rx_status::EOP,
            0,
        );
        let mut out = vec![0u8; RX_BUF_SIZE + 16];
        assert_eq!(nic.receive(&mut out), Err(NetError::NoPacket));
        assert_eq!(nic.stats.rx_length_errors, 1);
        assert_eq!(nic.stats.rx_errors, 1);
        assert!(!nic.rx.load(0).is_done());
    }

    #[test]
    fn last_tx_completion_tracks_submitted_slot() {
        let mut nic = make_nic();
        assert!(nic.is_transmit_complete());
        let frame = [0x33u8; 60];
        assert_eq!(nic.transmit(&frame), Ok(()));
        assert_eq!(nic.tx_pending, 1);
        assert_eq!(nic.tx.tail(), 1);
        assert!(!nic.is_transmit_complete());
        {
            let mut d = nic.tx.desc_mut(0);
            d.status = tx_status::DD;
        }
        assert!(nic.is_transmit_complete());
        assert!(nic.tx_is_done(0));
    }

    #[test]
    fn handle_interrupt_reclaims_completed_tx_and_counts_errors() {
        let mut nic = make_nic();
        let frame = [0x44u8; 60];
        nic.transmit(&frame).unwrap();
        {
            let mut d = nic.tx.desc_mut(0);
            d.status = tx_status::DD | tx_status::LC | tx_status::TU | tx_status::EC;
        }
        unsafe {
            wr(nic.mmio, regs::ICR, int_bits::TXDW);
        }
        let icr = nic.handle_interrupt();
        assert_eq!(icr & int_bits::TXDW, int_bits::TXDW);
        assert_eq!(nic.tx_pending, 0);
        assert_eq!(nic.stats.tx_late_collision, 1);
        assert_eq!(nic.stats.tx_underrun, 1);
        assert_eq!(nic.stats.tx_errors, 3);
        assert!(!nic.tx.is_done(0));
    }
}
