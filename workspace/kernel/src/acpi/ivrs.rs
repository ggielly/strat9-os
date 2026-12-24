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

//! IVRS (I/O Virtualization Reporting Structure) : AMD IOMMU ACPI table.
//!
//! Firmware tables are untrusted input. Every block and device entry walk is
//! bounded by the declared table length before any field is read.

use super::sdt::Sdt;
use zerocopy::FromBytes;

/// ACPI signature for the IVRS table.
pub const IVRS_SIGNATURE: &[u8; 4] = b"IVRS";

/// Fixed header of the IVRS ACPI table (AMD IOMMU).
#[derive(Clone, Copy, Debug, FromBytes)]
#[repr(C, packed)]
pub struct IvrsHeader {
    pub header: Sdt,
    /// Virtualisation information.
    pub ivinfo: u16,
    pub _reserved1: u8,
    /// Flags: bit 0 = Draint, bit 1 = Coherent.
    pub flags: u8,
    /// Total length of the IVRS table including all IVHD/IVMD blocks.
    pub total_length: u16,
    /// Number of device entries across all IVHD blocks.
    pub dev_entry_count: u16,
    /// Byte offset from the start of the table to the first IVHD/IVMD entry.
    pub entry_offset: u16,
}

impl IvrsHeader {
    /// Locate and return the IVRS table from ACPI (length-checked).
    pub fn get() -> Option<&'static Self> {
        super::get_table::<IvrsHeader>(IVRS_SIGNATURE)
    }

    /// Check whether the Draint flag is set (all devices behind IOMMU).
    pub fn has_draint(&self) -> bool {
        self.flags & 0x01 != 0
    }

    /// Check whether the Coherent flag is set (I/O coherent).
    pub fn is_coherent(&self) -> bool {
        self.flags & 0x02 != 0
    }

    /// Return the number of IVHD/IVMD entries.
    pub fn ivhd_ivmd_count(&self) -> usize {
        // Not directly stored; caller must walk entries.
        0
    }

    /// Iterate over all IVHD/IVMD blocks and device entries within IVHD blocks.
    pub fn entries(&self) -> IvrsEntryIter<'_> {
        let total_len = self.header.length as usize;
        let header_len = core::mem::size_of::<Self>();
        let offset = self.entry_offset as usize;
        if total_len < header_len
            || total_len > super::MAX_ACPI_TABLE_LEN
            || offset < header_len
            || offset > total_len
        {
            return IvrsEntryIter {
                base: core::ptr::null(),
                offset: 0,
                total_len: 0,
                _phantom: core::marker::PhantomData,
            };
        }
        IvrsEntryIter {
            base: self as *const Self as *const u8,
            offset,
            total_len,
            _phantom: core::marker::PhantomData,
        }
    }
}

/// IVHD (I/O Virtualization Hardware Definition) block type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IvhdType {
    /// Legacy IVHD block (type 0x10).
    LegacyV10 = 0x10,
    /// Extended IVHD block (type 0x11, adds MMIO base).
    ExtendedV11 = 0x11,
}

/// IVHD block flags.
#[derive(Clone, Copy, Debug)]
pub struct IvhdFlags(u8);

impl IvhdFlags {
    /// IOTLB support flag.
    pub fn iotlb_support(&self) -> bool {
        self.0 & 0x01 != 0
    }
    /// Prefetch support flag.
    pub fn prefetch_support(&self) -> bool {
        self.0 & 0x02 != 0
    }
    /// PPR support flag.
    pub fn ppr_support(&self) -> bool {
        self.0 & 0x04 != 0
    }
}

/// Parsed IVHD (I/O Virtualization Hardware Definition) block.
#[derive(Clone, Debug)]
pub struct IvhdBlock {
    /// IVHD type (0x10 = legacy, 0x11 = extended).
    pub typ: IvhdType,
    /// Flags.
    pub flags: IvhdFlags,
    /// Length of this IVHD block (including device entries).
    pub length: u16,
    /// PCI device ID of the IOMMU itself.
    pub device_id: u16,
    /// Offset into PCI capability space for the IOMMU capabilities.
    pub capability_offset: u16,
    /// I/O APIC ID associated with this IOMMU (legacy field, 0 when absent).
    pub ioapic_id: u8,
    /// Physical base address of the IOMMU registers.
    pub iommu_base: u64,
    /// PCI segment group.
    pub pci_segment: u16,
    /// MMIO base address (only for extended type 0x11).
    pub mmio_base: Option<u64>,
    /// Raw address of the first device entry in this block.
    device_entries_off: u64,
    /// Length available for device entries.
    device_entries_len: usize,
}

/// IVMD (I/O Virtualisation Memory Definition) block.
#[derive(Clone, Copy, Debug)]
pub struct IvmdBlock {
    /// IVMD type (0x20 = reserved, 0x22 = non-translated).
    pub typ: u8,
    /// Flags.
    pub flags: u8,
    /// Length of this IVMD block.
    pub length: u16,
    /// Device ID associated with this memory region.
    pub device_id: u16,
    /// PCI segment group.
    pub pci_segment: u16,
    /// IOMMU base address (for exclusion ranges).
    pub iommu_base: u64,
    /// Reserved memory region: starting physical address.
    pub start_addr: u64,
    /// Reserved memory region: length.
    pub length_bytes: u64,
}

/// A device entry inside an IVHD block.
#[derive(Clone, Copy, Debug)]
pub struct IvhdDeviceEntry {
    /// Raw entry type byte (see AMD IOMMU spec §3.4).
    pub raw_type: u8,
    /// Device ID (BDF format: bus:device:function).
    pub device_id: u16,
    /// Data field (meaning depends on entry type).
    pub data: [u8; 4],
    /// Extended data (alias/extended device ID, if present).
    pub ext_data: Option<u16>,
    /// Is this a range entry (covering multiple consecutive device IDs)?
    pub is_range: bool,
    /// For range entries: the number of devices covered (1..256).
    pub range_count: u8,
}

/// Iterator over IVHD/IVMD blocks and device entries therein.
pub struct IvrsEntryIter<'a> {
    base: *const u8,
    offset: usize,
    total_len: usize,
    _phantom: core::marker::PhantomData<&'a ()>,
}

impl<'a> IvrsEntryIter<'a> {
    fn read_u16(&self, off: usize) -> Option<u16> {
        if off.checked_add(2)? > self.total_len {
            return None;
        }
        let p = unsafe { self.base.add(off) } as *const u8;
        Some(u16::from_le_bytes(unsafe { [core::ptr::read_unaligned(p), core::ptr::read_unaligned(p.add(1))] }))
    }

    fn read_u64(&self, off: usize) -> Option<u64> {
        if off.checked_add(8)? > self.total_len {
            return None;
        }
        let mut raw = [0u8; 8];
        for (i, b) in raw.iter_mut().enumerate() {
            *b = unsafe { *self.base.add(off + i) };
        }
        Some(u64::from_le_bytes(raw))
    }

    /// Return the next block (IVHD or IVMD).
    pub fn next_block(&mut self) -> Option<IvrsBlock> {
        if self.base.is_null() || self.offset >= self.total_len {
            return None;
        }
        let remaining = self.total_len - self.offset;
        if remaining < 4 {
            return None;
        }
        let typ = unsafe { *self.base.add(self.offset) };
        match typ {
            0x10 | 0x11 => {
                let header_len = if typ == 0x10 { 24usize } else { 32usize };
                if remaining < header_len {
                    return None;
                }
                let flags = unsafe { *self.base.add(self.offset + 1) };
                let block_len = self.read_u16(self.offset + 2)? as usize;
                if block_len < header_len || block_len > remaining {
                    return None;
                }
                let device_id = self.read_u16(self.offset + 4)?;
                let capability_offset = self.read_u16(self.offset + 6)?;
                let iommu_base = self.read_u64(self.offset + 8)?;
                let pci_segment = self.read_u16(self.offset + 16)?;
                let mmio = if typ == 0x11 {
                    Some(self.read_u64(self.offset + 24)?)
                } else {
                    None
                };
                let entry_off = self.offset.checked_add(header_len)?;
                let entry_len = block_len - header_len;
                let base_addr = unsafe { self.base.add(entry_off) } as u64;
                self.offset = self.offset.checked_add(block_len)?;
                Some(IvrsBlock::Ivhd(IvhdBlock {
                    typ: if typ == 0x10 {
                        IvhdType::LegacyV10
                    } else {
                        IvhdType::ExtendedV11
                    },
                    flags: IvhdFlags(flags),
                    length: block_len as u16,
                    device_id,
                    capability_offset,
                    ioapic_id: 0,
                    iommu_base,
                    pci_segment,
                    mmio_base: mmio,
                    device_entries_off: base_addr,
                    device_entries_len: entry_len,
                }))
            }
            0x20 | 0x22 => {
                const IVMD_HEADER_LEN: usize = 32;
                if remaining < IVMD_HEADER_LEN {
                    return None;
                }
                let flags = unsafe { *self.base.add(self.offset + 1) };
                let block_len = self.read_u16(self.offset + 2)? as usize;
                if block_len < IVMD_HEADER_LEN || block_len > remaining {
                    return None;
                }
                let device_id = self.read_u16(self.offset + 4)?;
                let pci_segment = self.read_u16(self.offset + 6)?;
                let iommu_base = self.read_u64(self.offset + 8)?;
                let start_addr = self.read_u64(self.offset + 16)?;
                let length_bytes = self.read_u64(self.offset + 24)?;
                self.offset = self.offset.checked_add(block_len)?;
                Some(IvrsBlock::Ivmd(IvmdBlock {
                    typ,
                    flags,
                    length: block_len as u16,
                    device_id,
                    pci_segment,
                    iommu_base,
                    start_addr,
                    length_bytes,
                }))
            }
            _ => None,
        }
    }
}

/// A block inside the IVRS table: either an IVHD or an IVMD.
#[derive(Clone, Debug)]
pub enum IvrsBlock {
    /// I/O Virtualization Hardware Definition : one IOMMU unit.
    Ivhd(IvhdBlock),
    /// I/O Virtualization Memory Definition : reserved memory region.
    Ivmd(IvmdBlock),
}

impl IvhdBlock {
    /// Iterate over device entries within this IVHD block.
    pub fn device_entries(&self) -> IvhdDevEntryIter<'_> {
        IvhdDevEntryIter {
            base: self.device_entries_off as *const u8,
            remaining: self.device_entries_len,
            _phantom: core::marker::PhantomData,
        }
    }

    /// Return a human-readable summary of this IOMMU unit.
    pub fn summary(&self) -> alloc::string::String {
        use alloc::fmt::Write;
        let mut s = alloc::string::String::new();
        let _ = write!(
            s,
            "IVHD type={:?} flags={:#04x} dev_id={:#06x} cap_off={:#06x} ioapic={} iommu_base={:#018x} seg={}",
            self.typ,
            self.flags.0,
            self.device_id,
            self.capability_offset,
            self.ioapic_id,
            self.iommu_base,
            self.pci_segment,
        );
        if let Some(mmio) = self.mmio_base {
            let _ = write!(s, " mmio_base={:#018x}", mmio);
        }
        s
    }
}

/// Iterator over device entries inside an IVHD block.
pub struct IvhdDevEntryIter<'a> {
    base: *const u8,
    remaining: usize,
    _phantom: core::marker::PhantomData<&'a ()>,
}

impl<'a> IvhdDevEntryIter<'a> {
    fn read_u8(&self, off: usize) -> Option<u8> {
        if off >= self.remaining {
            return None;
        }
        Some(unsafe { *self.base.add(off) })
    }

    fn read_u16(&self, off: usize) -> Option<u16> {
        if off.checked_add(2)? > self.remaining {
            return None;
        }
        let p = unsafe { self.base.add(off) };
        Some(u16::from_le_bytes(unsafe {
            [core::ptr::read_unaligned(p), core::ptr::read_unaligned(p.add(1))]
        }))
    }

    /// Advance to the next device entry.
    pub fn next_entry(&mut self) -> Option<IvhdDeviceEntry> {
        if self.base.is_null() || self.remaining < 4 {
            return None;
        }
        let raw_type = self.read_u8(0)?;
        let entry_size = match raw_type {
            0x00 | 0x01 | 0x02 | 0x03 => 4,
            0x04..=0x07
            | 0x20..=0x23
            | 0x40..=0x43
            | 0x50..=0x53
            | 0x60..=0x63
            | 0xF0 => 8,
            0x70..=0x73 => 16,
            _ => return None,
        };
        if entry_size > self.remaining {
            return None;
        }
        let device_id = self.read_u16(1)?;
        let mut data = [0u8; 4];
        if entry_size >= 8 {
            for (i, b) in data.iter_mut().enumerate() {
                *b = self.read_u8(4 + i)?;
            }
        }
        let (is_range, range_count, ext_data) = match raw_type {
            0x04..=0x07 => (true, self.read_u8(4)?, None),
            0x40..=0x43 | 0x60..=0x63 => (false, 0, Some(self.read_u16(4)?)),
            0x70..=0x73 => (
                true,
                self.read_u8(6)?,
                Some(self.read_u16(4)?),
            ),
            0xF0 => (false, 0, Some(self.read_u16(4)?)),
            _ => (false, 0, None),
        };

        let entry = IvhdDeviceEntry {
            raw_type,
            device_id,
            data,
            ext_data,
            is_range,
            range_count,
        };

        self.base = unsafe { self.base.add(entry_size) };
        self.remaining -= entry_size;
        Some(entry)
    }

    /// Collect all remaining device entries into a Vec.
    pub fn collect(&mut self) -> alloc::vec::Vec<IvhdDeviceEntry> {
        let mut entries = alloc::vec::Vec::new();
        while let Some(e) = self.next_entry() {
            entries.push(e);
        }
        entries
    }
}

/// Top-level IVRS table wrapper.
pub struct Ivrs {
    header: &'static IvrsHeader,
}

impl Ivrs {
    /// Locate and validate the IVRS ACPI table.
    pub fn get() -> Option<Self> {
        let header = IvrsHeader::get()?;
        let len = header.header.length as usize;
        if len < core::mem::size_of::<IvrsHeader>()
            || len > super::MAX_ACPI_TABLE_LEN
            || header.entry_offset as usize > len
        {
            return None;
        }
        let mut sum = 0u8;
        for i in 0..len {
            sum = sum.wrapping_add(unsafe { *(header as *const IvrsHeader as *const u8).add(i) });
        }
        if sum != 0 {
            return None;
        }
        Some(Ivrs { header })
    }

    /// Return a reference to the parsed header.
    pub fn header(&self) -> &'static IvrsHeader {
        self.header
    }

    /// Iterate over all IVHD/IVMD blocks.
    pub fn blocks(&self) -> IvrsEntryIter<'_> {
        self.header.entries()
    }

    /// Return the number of IOMMU units described by IVHD blocks.
    pub fn iommu_count(&self) -> usize {
        let mut count = 0;
        let mut iter = self.blocks();
        while let Some(block) = iter.next_block() {
            if matches!(block, IvrsBlock::Ivhd(_)) {
                count += 1;
            }
        }
        count
    }

    /// Collect all IVHD (IOMMU) blocks into a Vec.
    pub fn ivhd_blocks(&self) -> alloc::vec::Vec<IvhdBlock> {
        let mut blocks = alloc::vec::Vec::new();
        let mut iter = self.blocks();
        while let Some(block) = iter.next_block() {
            if let IvrsBlock::Ivhd(hd) = block {
                blocks.push(hd);
            }
        }
        blocks
    }

    /// Collect all IVMD (reserved memory) blocks into a Vec.
    pub fn ivmd_blocks(&self) -> alloc::vec::Vec<IvmdBlock> {
        let mut blocks = alloc::vec::Vec::new();
        let mut iter = self.blocks();
        while let Some(block) = iter.next_block() {
            if let IvrsBlock::Ivmd(md) = block {
                blocks.push(md);
            }
        }
        blocks
    }

    /// Dump a human-readable summary to the kernel log.
    pub fn dump(&self) {
        let dev_entry_count =
            unsafe { core::ptr::read_unaligned(core::ptr::addr_of!(self.header.dev_entry_count)) };
        let entry_offset =
            unsafe { core::ptr::read_unaligned(core::ptr::addr_of!(self.header.entry_offset)) };
        log::info!(
            "IVRS: Draint={} Coherent={} entries={} entry_offset={}",
            self.header.has_draint(),
            self.header.is_coherent(),
            dev_entry_count,
            entry_offset,
        );

        let mut ivhd_idx = 0;
        let mut iter = self.blocks();
        while let Some(block) = iter.next_block() {
            match block {
                IvrsBlock::Ivhd(hd) => {
                    log::info!("  IVHD #{}: {}", ivhd_idx, hd.summary());
                    let mut dev_iter = hd.device_entries();
                    let mut dev_count = 0;
                    while let Some(dev) = dev_iter.next_entry() {
                        log::debug!(
                            "    device type={:#04x} id={:#06x} data={:02x}{:02x}{:02x}{:02x}",
                            dev.raw_type,
                            dev.device_id,
                            dev.data[0],
                            dev.data[1],
                            dev.data[2],
                            dev.data[3],
                        );
                        dev_count += 1;
                    }
                    log::info!("    -> {} device entries", dev_count);
                    ivhd_idx += 1;
                }
                IvrsBlock::Ivmd(md) => {
                    let end = md.start_addr.saturating_add(md.length_bytes);
                    log::info!(
                        "  IVMD: type={:#04x} flags={:#04x} dev_id={:#06x} iommu_base={:#018x} region={:#018x}-{:#018x}",
                        md.typ,
                        md.flags,
                        md.device_id,
                        md.iommu_base,
                        md.start_addr,
                        end,
                    );
                }
            }
        }
    }
}
