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

//! Pure model of APIC virtualization and posted interrupts.
//!
//! Three architectural objects are modeled without touching hardware:
//!
//! - [`VirtualApic`]: the 4 KiB virtual-APIC page (xAPIC register layout) with
//!   TPR/PPR priority, IRR/ISR/TMR vectors and EOI handling;
//! - [`PostedInterruptDescriptor`]: the 64-byte posted-interrupt descriptor
//!   (`PIR`, `PON`, `SN`, notification vector/destination);
//! - [`Apicv`]: combines both with the EOI-exit bitmap to model virtual
//!   interrupt delivery (`VIRR -> VISR` when the guest is interruptible) and
//!   posted-interrupt processing (notification vector moves `PIR` bits into
//!   the virtual IRR).
//!
//! The kernel layer can map the virtual-APIC page into a VMCS field, post
//! interrupts to a vCPU and let the model decide whether a notification IPI
//! is required and which vector becomes deliverable.

/// Size of the virtual-APIC page (one 4 KiB frame).
pub const VIRTUAL_APIC_SIZE: usize = 4096;
/// Size of the posted-interrupt descriptor (64 bytes).
pub const POSTED_DESCRIPTOR_SIZE: usize = 64;
/// Default notification vector used by the model.
pub const DEFAULT_NOTIFICATION_VECTOR: u8 = 0xFE;
/// Number of 32-bit words in the 256-bit EOI-exit bitmap.
pub const EOI_EXIT_WORDS: usize = 4;

/// Register offsets inside the virtual-APIC page (same as xAPIC MMIO).
pub mod apic_reg {
    pub const ID: usize = 0x20;
    pub const VERSION: usize = 0x30;
    pub const TPR: usize = 0x80;
    pub const PPR: usize = 0xA0;
    pub const EOI: usize = 0xB0;
    pub const LDR: usize = 0xD0;
    pub const DFR: usize = 0xE0;
    pub const SVR: usize = 0xF0;
    pub const ISR: usize = 0x100;
    pub const TMR: usize = 0x180;
    pub const IRR: usize = 0x200;
}

/// Vecror control: SVR enable bit.
pub const SVR_ENABLE: u32 = 1 << 8;
/// Default SVR value after reset (software enable).
pub const SVR_DEFAULT: u32 = 0x0000_01FF;
/// Version register value (xAPIC). 
pub const VERSION_VALUE: u32 = 0x0005_0014;

/// Result of posting one interrupt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PostOutcome {
    /// A new PIR bit was set; a notification IPI is needed unless suppressed.
    Posted,
    /// The vector was already pending in the PIR.
    AlreadyPending,
    /// The vector was rejected (zero or spurious vector).
    Rejected,
}

/// Result of an EOI write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EoiOutcome {
    /// Vector whose in-service bit was cleared.
    pub vector: Option<u8>,
    /// True when the EOI-exit bitmap requires a VM exit for this vector.
    pub exit_required: bool,
}

/// The architectural 4 KiB virtual-APIC page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VirtualApic {
    bytes: [u8; VIRTUAL_APIC_SIZE],
}

impl Default for VirtualApic {
    fn default() -> Self {
        Self::new(0)
    }
}

impl VirtualApic {
    /// Creates a virtual-APIC page with `id` at APICID and SVR enabled.
    pub fn new(id: u8) -> Self {
        let mut page = Self {
            bytes: [0; VIRTUAL_APIC_SIZE],
        };
        page.write_u32(apic_reg::ID, u32::from(id) << 24);
        page.write_u32(apic_reg::VERSION, VERSION_VALUE);
        page.write_u32(apic_reg::LDR, (u32::from(id) << 24) | 0x0001_0000);
        page.write_u32(apic_reg::DFR, 0xFFFF_FFFF);
        page.write_u32(apic_reg::SVR, SVR_DEFAULT);
        page
    }

    /// Rebuilds a virtual-APIC page from raw 4 KiB bytes.
    pub fn from_page(bytes: [u8; VIRTUAL_APIC_SIZE]) -> Self {
        Self { bytes }
    }

    /// Raw page bytes (to copy into the VMCS virtual-APIC page).
    pub fn page(&self) -> &[u8; VIRTUAL_APIC_SIZE] {
        &self.bytes
    }

    /// Mutable raw page bytes.
    pub fn page_mut(&mut self) -> &mut [u8; VIRTUAL_APIC_SIZE] {
        &mut self.bytes
    }

    fn read_u32(&self, offset: usize) -> u32 {
        let mut word = [0u8; 4];
        if offset + 4 <= self.bytes.len() {
            word.copy_from_slice(&self.bytes[offset..offset + 4]);
        }
        u32::from_le_bytes(word)
    }

    fn write_u32(&mut self, offset: usize, value: u32) {
        if offset + 4 <= self.bytes.len() {
            self.bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
    }

    /// Virtual APIC identifier.
    pub fn id(&self) -> u8 {
        (self.read_u32(apic_reg::ID) >> 24) as u8
    }

    /// Spurious vector register.
    pub fn svr(&self) -> u32 {
        self.read_u32(apic_reg::SVR)
    }

    /// True when the spurious interrupt enable bit is set.
    pub fn enabled(&self) -> bool {
        self.svr() & SVR_ENABLE != 0
    }

    /// Task priority register (low byte).
    pub fn tpr(&self) -> u8 {
        self.bytes[apic_reg::TPR]
    }

    /// Reads a virtual-APIC register.
    pub fn read(&self, offset: usize, size: u8) -> u32 {
        if offset % 4 != 0 || !matches!(size, 1 | 2 | 4) {
            return 0;
        }
        let word = match offset {
            apic_reg::ID..=apic_reg::SVR => self.read_u32(offset & !3),
            offset if offset >= apic_reg::ISR && offset < apic_reg::ISR + 0x20 => {
                self.read_u32(offset & !3)
            }
            offset if offset >= apic_reg::TMR && offset < apic_reg::TMR + 0x20 => {
                self.read_u32(offset & !3)
            }
            offset if offset >= apic_reg::IRR && offset < apic_reg::IRR + 0x20 => {
                self.read_u32(offset & !3)
            }
            _ => 0,
        };
        if size == 4 {
            return word;
        }
        let shift = 8 * (offset & 3) as u32;
        word >> shift
    }

    /// Writes a virtual-APIC register; returns true if an EOI was requested.
    pub fn write(&mut self, offset: usize, size: u8, value: u32) -> bool {
        if offset % 4 != 0 || size != 4 {
            return false;
        }
        match offset {
            apic_reg::TPR => {
                self.bytes[apic_reg::TPR] = (value & 0xFF) as u8;
            }
            apic_reg::EOI => return true,
            apic_reg::SVR => {
                self.write_u32(apic_reg::SVR, value & 0x0000_01FF);
            }
            apic_reg::LDR => {
                self.write_u32(apic_reg::LDR, value & 0xFF00_0000);
            }
            apic_reg::DFR => {
                self.write_u32(apic_reg::DFR, value);
            }
            _ => {}
        }
        false
    }

    /// Injects `vector` into the virtual IRR.
    pub fn inject(&mut self, vector: u8) {
        let offset = apic_reg::IRR + ((vector as usize) >> 5) * 4;
        let bit = 1u32 << (vector & 31);
        let value = self.read_u32(offset) | bit;
        self.write_u32(offset, value);
    }

    /// Sets or clears an IRR bit (diagnostic/snapshot helpers).
    pub fn set_irr(&mut self, vector: u8, pending: bool) {
        let offset = apic_reg::IRR + ((vector as usize) >> 5) * 4;
        let bit = 1u32 << (vector & 31);
        let mut value = self.read_u32(offset);
        if pending {
            value |= bit;
        } else {
            value &= !bit;
        }
        self.write_u32(offset, value);
    }

    /// Highest vector present in a 256-bit vector bitmap.
    pub fn highest_in(bitmap: &[u32; 8]) -> Option<u8> {
        for (index, word) in bitmap.iter().enumerate().rev() {
            if *word != 0 {
                return Some((index as u8) * 32 + (31 - word.leading_zeros() as u8));
            }
        }
        None
    }

    fn word_slice(&self, base: usize, out: &mut [u32; 8]) {
        for (index, word) in out.iter_mut().enumerate() {
            *word = self.read_u32(base + index * 4);
        }
    }

    /// Current IRR bitmap.
    pub fn irr(&self) -> [u32; 8] {
        let mut out = [0u32; 8];
        self.word_slice(apic_reg::IRR, &mut out);
        out
    }

    /// Current ISR bitmap.
    pub fn isr(&self) -> [u32; 8] {
        let mut out = [0u32; 8];
        self.word_slice(apic_reg::ISR, &mut out);
        out
    }

    /// Processor priority: max of TPR class and highest in-service class.
    pub fn ppr(&self) -> u8 {
        let mut ppr = self.tpr() & 0xF0;
        if let Some(vector) = Self::highest_in(&self.isr()) {
            ppr = ppr.max(vector & 0xF0);
        }
        ppr
    }

    /// Highest-priority deliverable vector from IRR, honoring PPR.
    pub fn pending_vector(&self) -> Option<u8> {
        if !self.enabled() {
            return None;
        }
        let ppr = self.ppr();
        let irr = self.irr();
        let mut best: Option<u8> = None;
        for vector in 0..=255u8 {
            if vector & 0xF0 <= ppr {
                continue;
            }
            let word = irr[(vector as usize) >> 5];
            if word & (1u32 << (vector & 31)) != 0 {
                best = Some(vector);
                break;
            }
        }
        best
    }

    /// Moves the highest deliverable IRR vector into ISR (virtual interrupt
    /// delivery: `VIRR -> VISR`) and returns the delivered vector.
    pub fn deliver(&mut self, interruptible: bool) -> Option<u8> {
        if !interruptible {
            return None;
        }
        let vector = self.pending_vector()?;
        let irr_offset = apic_reg::IRR + ((vector as usize) >> 5) * 4;
        let isr_offset = apic_reg::ISR + ((vector as usize) >> 5) * 4;
        let bit = 1u32 << (vector & 31);
        self.write_u32(irr_offset, self.read_u32(irr_offset) & !bit);
        self.write_u32(isr_offset, self.read_u32(isr_offset) | bit);
        Some(vector)
    }

    /// Clears the highest in-service vector on EOI and returns it.
    pub fn acknowledge_eoi(&mut self) -> Option<u8> {
        let vector = Self::highest_in(&self.isr())?;
        let offset = apic_reg::ISR + ((vector as usize) >> 5) * 4;
        let bit = 1u32 << (vector & 31);
        self.write_u32(offset, self.read_u32(offset) & !bit);
        Some(vector)
    }

    /// Number of pending IRR bits.
    pub fn pending_irr_count(&self) -> u32 {
        self.irr().iter().map(|word| word.count_ones()).sum()
    }
}

/// The 64-byte posted-interrupt descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PostedInterruptDescriptor {
    /// Posted-interrupt requests (256 bits).
    pub pir: [u32; 8],
    /// Posted-interrupt notification (outstanding notifications).
    pub pon: u32,
    /// Suppress notification flag.
    pub sn: bool,
    /// Notification vector.
    pub notification_vector: u8,
    /// Notification destination (APIC id).
    pub notification_destination: u8,
}

impl Default for PostedInterruptDescriptor {
    fn default() -> Self {
        Self::new(DEFAULT_NOTIFICATION_VECTOR, 0)
    }
}

impl PostedInterruptDescriptor {
    /// Creates an empty descriptor for `notification_vector`.
    pub const fn new(notification_vector: u8, notification_destination: u8) -> Self {
        Self {
            pir: [0; 8],
            pon: 0,
            sn: false,
            notification_vector,
            notification_destination,
        }
    }

    /// Sets the PIR bit of `vector`; returns true when newly pending.
    pub fn post(&mut self, vector: u8) -> bool {
        if vector == 0 || vector == 0xFF {
            return false;
        }
        let word = &mut self.pir[(vector as usize) >> 5];
        let bit = 1u32 << (vector & 31);
        if *word & bit != 0 {
            return false;
        }
        *word |= bit;
        self.pon = self.pon.saturating_add(1);
        true
    }

    /// Number of vectors pending in the PIR.
    pub fn pending_count(&self) -> u32 {
        self.pir.iter().map(|word| word.count_ones()).sum()
    }

    /// True when at least one PIR bit is set.
    pub fn has_pending(&self) -> bool {
        self.pir.iter().any(|word| *word != 0)
    }

    /// True when a notification IPI must be sent to the target vCPU.
    pub fn needs_notification(&self) -> bool {
        !self.sn && self.has_pending()
    }

    /// Suppresses or allows posted-interrupt notifications (SN bit).
    pub fn set_suppress_notifications(&mut self, suppress: bool) {
        self.sn = suppress;
    }

    /// Encodes the descriptor into its 64-byte architectural layout.
    pub fn encode(&self) -> [u8; POSTED_DESCRIPTOR_SIZE] {
        let mut bytes = [0u8; POSTED_DESCRIPTOR_SIZE];
        for (index, word) in self.pir.iter().enumerate() {
            bytes[index * 4..index * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }
        bytes[32..36].copy_from_slice(&self.pon.to_le_bytes());
        bytes[36..40].copy_from_slice(&u32::from(self.sn).to_le_bytes());
        bytes[40] = self.notification_vector;
        bytes[42] = self.notification_destination;
        bytes
    }

    /// Decodes a 64-byte descriptor.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < POSTED_DESCRIPTOR_SIZE {
            return None;
        }
        let mut pir = [0u32; 8];
        for (index, word) in pir.iter_mut().enumerate() {
            *word = u32::from_le_bytes(bytes[index * 4..index * 4 + 4].try_into().ok()?);
        }
        Some(Self {
            pir,
            pon: u32::from_le_bytes(bytes[32..36].try_into().ok()?),
            sn: u32::from_le_bytes(bytes[36..40].try_into().ok()?) != 0,
            notification_vector: bytes[40],
            notification_destination: bytes[42],
        })
    }
}

/// Serializable APICv state of one vCPU.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApicvSnapshot {
    pub virtual_apic: VirtualApic,
    pub posted: PostedInterruptDescriptor,
    pub eoi_exit_bitmap: [u32; EOI_EXIT_WORDS],
    pub delivered_vectors: u32,
}

/// Combined APICv state of one vCPU.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Apicv {
    pub virtual_apic: VirtualApic,
    pub posted: PostedInterruptDescriptor,
    /// 256-bit EOI-exit bitmap (bit N = exit on EOI for vector N).
    pub eoi_exit_bitmap: [u32; EOI_EXIT_WORDS],
    /// Number of vectors delivered through virtual interrupt delivery or the
    /// posted-interrupt path (diagnostic).
    pub delivered_vectors: u32,
}

impl Apicv {
    /// Creates the APICv state for a vCPU with local APIC id `apic_id`.
    pub fn new(apic_id: u8) -> Self {
        Self {
            virtual_apic: VirtualApic::new(apic_id),
            posted: PostedInterruptDescriptor::new(DEFAULT_NOTIFICATION_VECTOR, apic_id),
            eoi_exit_bitmap: [0; EOI_EXIT_WORDS],
            delivered_vectors: 0,
        }
    }

    /// Sets whether the EOI-exit bitmap requests a VM exit for `vector`.
    pub fn set_eoi_exit(&mut self, vector: u8, exit: bool) {
        let word = &mut self.eoi_exit_bitmap[(vector as usize) >> 5];
        let bit = 1u32 << (vector & 31);
        if exit {
            *word |= bit;
        } else {
            *word &= !bit;
        }
    }

    /// True when EOI for `vector` requires a VM exit.
    pub fn eoi_exit_enabled(&self, vector: u8) -> bool {
        self.eoi_exit_bitmap[(vector as usize) >> 5] & (1u32 << (vector & 31)) != 0
    }

    /// Reads a virtual-APIC register.
    pub fn read(&self, offset: usize, size: u8) -> u32 {
        self.virtual_apic.read(offset, size)
    }

    /// Writes a virtual-APIC register; returns the EOI outcome when an EOI
    /// was written (otherwise `exit_required == false`).
    pub fn write(&mut self, offset: usize, size: u8, value: u32) -> EoiOutcome {
        let is_eoi = offset == apic_reg::EOI && size == 4;
        self.virtual_apic.write(offset, size, value);
        if !is_eoi {
            return EoiOutcome {
                vector: None,
                exit_required: false,
            };
        }
        let vector = self.virtual_apic.acknowledge_eoi();
        let exit_required = vector
            .map(|vector| self.eoi_exit_enabled(vector))
            .unwrap_or(false);
        EoiOutcome {
            vector,
            exit_required,
        }
    }

    /// Posts `vector` to the target vCPU.
    pub fn post_interrupt(&mut self, vector: u8) -> PostOutcome {
        if vector == 0 || vector == 0xFF {
            return PostOutcome::Rejected;
        }
        if self.posted.post(vector) {
            PostOutcome::Posted
        } else {
            PostOutcome::AlreadyPending
        }
    }

    /// Notification-vector handler: moves PIR bits into the virtual IRR when
    /// `Notification` matches the descriptor's notification vector.
    ///
    /// Returns the number of vectors moved.
    pub fn handle_notification(&mut self, notification: u8) -> u32 {
        if notification != self.posted.notification_vector {
            return 0;
        }
        let mut moved = 0u32;
        for word_index in 0..8usize {
            let mut bits = self.posted.pir[word_index];
            if bits == 0 {
                continue;
            }
            self.posted.pir[word_index] = 0;
            while bits != 0 {
                let bit = bits.trailing_zeros() as u8;
                bits &= bits - 1;
                let vector = (word_index as u8) * 32 + bit;
                self.virtual_apic.inject(vector);
                moved += 1;
            }
        }
        moved
    }

    /// Virtual interrupt delivery: moves the highest deliverable VIRR vector
    /// into VISR when `interruptible` is true.
    pub fn evaluate_delivery(&mut self, interruptible: bool) -> Option<u8> {
        let vector = self.virtual_apic.deliver(interruptible);
        if vector.is_some() {
            self.delivered_vectors = self.delivered_vectors.wrapping_add(1);
        }
        vector
    }

    /// Takes and clears the virtual IRR bitmap (diagnostic/forwarding path).
    pub fn drain_virtual_irr(&mut self) -> [u32; 8] {
        let mut out = [0u32; 8];
        for (index, word) in out.iter_mut().enumerate() {
            let offset = apic_reg::IRR + index * 4;
            *word = self.virtual_apic.read_u32(offset);
            self.virtual_apic.write_u32(offset, 0);
        }
        let count: u32 = out.iter().map(|word| word.count_ones()).sum();
        self.delivered_vectors = self.delivered_vectors.wrapping_add(count);
        out
    }

    /// Number of vectors pending across PIR and virtual IRR.
    pub fn pending_count(&self) -> u32 {
        self.posted.pending_count() + self.virtual_apic.pending_irr_count()
    }

    /// Current virtual processor priority.
    pub fn ppr(&self) -> u8 {
        self.virtual_apic.ppr()
    }

    /// Current virtual TPR.
    pub fn tpr(&self) -> u8 {
        self.virtual_apic.tpr()
    }

    /// Captures the APICv state (virtual page, PIR descriptor, EOI bitmap,
    /// delivered counter).
    pub fn snapshot(&self) -> ApicvSnapshot {
        ApicvSnapshot {
            virtual_apic: self.virtual_apic.clone(),
            posted: self.posted,
            eoi_exit_bitmap: self.eoi_exit_bitmap,
            delivered_vectors: self.delivered_vectors,
        }
    }

    /// Restores an [`Apicv`] from a snapshot.
    pub fn from_snapshot(snapshot: &ApicvSnapshot) -> Self {
        Self {
            virtual_apic: snapshot.virtual_apic.clone(),
            posted: snapshot.posted,
            eoi_exit_bitmap: snapshot.eoi_exit_bitmap,
            delivered_vectors: snapshot.delivered_vectors,
        }
    }
}

impl Default for Apicv {
    fn default() -> Self {
        Self::new(0)
    }
}
