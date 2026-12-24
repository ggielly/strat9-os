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

//! Support for the MADT ACPI table,
//! which includes interrupt and multicore info.
//! Inspired by Theseus OS.

use super::sdt::Sdt;
use zerocopy::FromBytes;

pub const MADT_SIGNATURE: &[u8; 4] = b"APIC";

/// The fixed-size components of the MADT ACPI table.
#[derive(Clone, Copy, Debug, FromBytes)]
#[repr(C, packed)]
pub struct MadtAcpiTable {
    pub header: Sdt,
    pub local_apic_phys_addr: u32,
    pub flags: u32,
}

impl MadtAcpiTable {
    /// Finds the MADT and returns a reference to it.
    pub fn get() -> Option<&'static MadtAcpiTable> {
        super::get_table::<MadtAcpiTable>(MADT_SIGNATURE)
    }
}

/// A MADT entry record, which precedes each actual MADT entry.
#[derive(Clone, Copy, Debug, FromBytes)]
#[repr(C, packed)]
struct EntryRecord {
    typ: u8,
    size: u8,
}

/// MADT Local APIC entry (Type 0)
#[derive(Copy, Clone, Debug, FromBytes)]
#[repr(C, packed)]
pub struct MadtLocalApic {
    _header: EntryRecord,
    pub processor: u8,
    pub apic_id: u8,
    pub flags: u32,
}

/// MADT Local x2APIC entry (Type 9)
#[derive(Copy, Clone, Debug, FromBytes)]
#[repr(C, packed)]
pub struct MadtLocalX2Apic {
    _header: EntryRecord,
    _reserved: u16,
    pub x2apic_id: u32,
    pub flags: u32,
    pub processor_uid: u32,
}

/// MADT I/O APIC entry (Type 1)
#[derive(Copy, Clone, Debug, FromBytes)]
#[repr(C, packed)]
pub struct MadtIoApic {
    _header: EntryRecord,
    pub id: u8,
    _reserved: u8,
    pub address: u32,
    pub gsi_base: u32,
}

/// MADT Interrupt Source Override (Type 2)
#[derive(Copy, Clone, Debug, FromBytes)]
#[repr(C, packed)]
pub struct MadtIntSrcOverride {
    _header: EntryRecord,
    pub bus_source: u8,
    pub irq_source: u8,
    pub gsi: u32,
    pub flags: u16,
}

/// MADT Local APIC Address Override (Type 5)
/// Replaces the 32-bit address in the MADT header with a 64-bit address.
#[derive(Copy, Clone, Debug, FromBytes)]
#[repr(C, packed)]
pub struct MadtLocalApicOverride {
    _header: EntryRecord,
    pub _reserved: u16,
    pub phys_addr: u64,
    pub flags: u32,
}

pub struct MadtInfo {
    pub local_apic_address: u64,
    pub flags: u32,
    pub local_apics: [Option<LocalApicEntry>; 32],
    pub local_apic_count: usize,
    pub io_apics: [Option<IoApicEntry>; 4],
    pub io_apic_count: usize,
    pub overrides: [Option<InterruptSourceOverride>; 16],
    pub override_count: usize,
}

#[derive(Clone, Copy, Debug)]
pub struct LocalApicEntry {
    pub processor: u8,
    pub apic_id: u32,
    pub flags: u32,
}

#[derive(Clone, Copy, Debug)]
pub struct IoApicEntry {
    pub id: u8,
    pub address: u32,
    pub gsi_base: u32,
}

#[derive(Clone, Copy, Debug)]
pub struct InterruptSourceOverride {
    pub bus_source: u8,
    pub irq_source: u8,
    pub gsi: u32,
    pub flags: u16,
}

impl InterruptSourceOverride {
    /// Get the polarity from the flags field.
    /// 0b00 = conforms to bus, 0b01 = active high, 0b11 = active low
    pub fn polarity(&self) -> u8 {
        (self.flags & 0x03) as u8
    }

    /// Get the trigger mode from the flags field.
    /// 0b00 = conforms to bus, 0b01 = edge, 0b11 = level
    pub fn trigger_mode(&self) -> u8 {
        ((self.flags >> 2) & 0x03) as u8
    }
}

impl MadtInfo {
    /// Look up an IRQ's GSI and polarity/trigger, applying source overrides.
    ///
    /// Returns (gsi, polarity, trigger_mode) for the given legacy IRQ.
    /// If no override exists, returns (irq as gsi, 0 = conform, 0 = conform).
    pub fn irq_to_gsi(&self, irq: u8) -> (u32, u8, u8) {
        for i in 0..self.override_count {
            if let Some(ref ovr) = self.overrides[i] {
                if ovr.irq_source == irq {
                    return (ovr.gsi, ovr.polarity(), ovr.trigger_mode());
                }
            }
        }
        // No override: GSI == IRQ, conform to bus defaults
        (irq as u32, 0, 0)
    }
}

/// Parses madt.
pub fn parse_madt() -> Option<MadtInfo> {
    let madt = super::get_table::<MadtAcpiTable>(MADT_SIGNATURE)?;
    let madt_ptr = madt as *const MadtAcpiTable;
    if madt.header.length < core::mem::size_of::<MadtAcpiTable>() as u32 {
        log::error!("ACPI: MADT length smaller than header");
        return None;
    }
    let madt_len = madt.header.length as usize;
    if madt_len > super::MAX_ACPI_TABLE_LEN {
        log::error!("ACPI: MADT length too large");
        return None;
    }
    let mut sum: u8 = 0;
    for i in 0..madt_len {
        sum = sum.wrapping_add(unsafe { *((madt_ptr as *const u8).add(i)) });
    }
    if sum != 0 {
        log::error!("ACPI: MADT checksum failed");
        return None;
    }

    let mut info = MadtInfo {
        local_apic_address: madt.local_apic_phys_addr as u64,
        flags: madt.flags,
        local_apics: [None; 32],
        local_apic_count: 0,
        io_apics: [None; 4],
        io_apic_count: 0,
        overrides: [None; 16],
        override_count: 0,
    };

    let total_length = madt_len;
    let entries_start = (madt_ptr as usize).checked_add(core::mem::size_of::<MadtAcpiTable>())?;
    let entries_end = (madt_ptr as usize).checked_add(total_length)?;
    if entries_start > entries_end {
        return None;
    }
    let mut offset = entries_start;

    while entries_end.saturating_sub(offset) >= 2 {
        let record = unsafe { &*(offset as *const EntryRecord) };
        let entry_type = record.typ;
        let entry_size = record.size as usize;

        if entry_size < 2 || entry_size > entries_end - offset {
            break;
        }

        match entry_type {
            0 if entry_size >= core::mem::size_of::<MadtLocalApic>() => {
                if info.local_apic_count < info.local_apics.len() {
                    let entry = unsafe { &*(offset as *const MadtLocalApic) };
                    // MADT flags bit 0: 1 = enabled, 0 = disabled (usable).
                    // Skip disabled APICs to avoid sending INIT+SIPI to a
                    // processor that will never respond (hangs on real hardware).
                    if entry.flags & 1 == 0 {
                        log::info!(
                            "MADT: skipping disabled Local APIC id={} processor={}",
                            entry.apic_id,
                            entry.processor,
                        );
                    } else {
                        info.local_apics[info.local_apic_count] = Some(LocalApicEntry {
                            processor: entry.processor,
                            apic_id: entry.apic_id as u32,
                            flags: entry.flags,
                        });
                        info.local_apic_count += 1;
                    }
                }
            }
            9 if entry_size >= core::mem::size_of::<MadtLocalX2Apic>() => {
                if info.local_apic_count < info.local_apics.len() {
                    let entry = unsafe { &*(offset as *const MadtLocalX2Apic) };
                    // Copy the packed fields out before use: taking a reference
                    // to a field of a `#[repr(C, packed)]` struct is UB.
                    let x2apic_id = entry.x2apic_id;
                    let processor_uid = entry.processor_uid;
                    let flags = entry.flags;
                    // Same enable semantics as Type 0: bit 0 set = enabled.
                    if flags & 1 == 0 {
                        log::info!(
                            "MADT: skipping disabled Local x2APIC id={} processor={}",
                            x2apic_id,
                            processor_uid,
                        );
                    } else {
                        info.local_apics[info.local_apic_count] = Some(LocalApicEntry {
                            processor: processor_uid as u8,
                            apic_id: x2apic_id,
                            flags,
                        });
                        info.local_apic_count += 1;
                    }
                }
            }
            1 if entry_size >= core::mem::size_of::<MadtIoApic>() => {
                if info.io_apic_count < info.io_apics.len() {
                    let entry = unsafe { &*(offset as *const MadtIoApic) };
                    info.io_apics[info.io_apic_count] = Some(IoApicEntry {
                        id: entry.id,
                        address: entry.address,
                        gsi_base: entry.gsi_base,
                    });
                    info.io_apic_count += 1;
                }
            }
            2 if entry_size >= core::mem::size_of::<MadtIntSrcOverride>() => {
                if info.override_count < info.overrides.len() {
                    let entry = unsafe { &*(offset as *const MadtIntSrcOverride) };
                    info.overrides[info.override_count] = Some(InterruptSourceOverride {
                        bus_source: entry.bus_source,
                        irq_source: entry.irq_source,
                        gsi: entry.gsi,
                        flags: entry.flags,
                    });
                    info.override_count += 1;
                }
            }
            5 if entry_size >= core::mem::size_of::<MadtLocalApicOverride>() => {
                let entry = unsafe { &*(offset as *const MadtLocalApicOverride) };
                let lapic_override_addr =
                    unsafe { core::ptr::read_unaligned(core::ptr::addr_of!((*entry).phys_addr)) };
                if entry.flags & 1 != 0 {
                    log::info!(
                        "MADT: Local APIC address override 0x{:X}",
                        lapic_override_addr
                    );
                    info.local_apic_address = lapic_override_addr;
                }
            }
            _ => {}
        }
        offset += entry_size;
    }

    Some(info)
}
