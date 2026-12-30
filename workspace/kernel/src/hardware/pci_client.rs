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

#[cfg(target_arch = "x86_64")]
use crate::arch::pci as arch_pci;
pub use crate::arch::pci::{
    cap_id, class, command, config, device, intel_eth, msi_cap, msi_ctrl, msix_cap, msix_ctrl,
    net_subclass, sata_progif, storage_subclass, vendor, MSI_ADDR_BASE, MSI_ADDR_DEST_SHIFT,
};
use crate::hardware::device::{Device, DeviceError};
use crate::hardware::device as device_registry;
use crate::vfs::{self, OpenFlags};
use alloc::{format, string::String, sync::Arc, vec::Vec};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bar {
    Io { port: u16 },
    Memory32 { addr: u32, prefetchable: bool },
    Memory64 { addr: u64, prefetchable: bool },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PciAddress {
    pub bus: u8,
    pub device: u8,
    pub function: u8,
}

impl PciAddress {
    /// Creates a new instance.
    pub const fn new(bus: u8, device: u8, function: u8) -> Self {
        Self {
            bus,
            device,
            function,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct PciDevice {
    pub address: PciAddress,
    pub vendor_id: u16,
    pub device_id: u16,
    pub subsystem_vendor_id: u16,
    pub subsystem_device_id: u16,
    pub class_code: u8,
    pub subclass: u8,
    pub prog_if: u8,
    pub revision: u8,
    pub header_type: u8,
    pub interrupt_line: u8,
    pub interrupt_pin: u8,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct ProbeCriteria {
    pub vendor_id: Option<u16>,
    pub device_id: Option<u16>,
    pub class_code: Option<u8>,
    pub subclass: Option<u8>,
    pub prog_if: Option<u8>,
}

impl ProbeCriteria {
    /// Performs the any operation.
    pub const fn any() -> Self {
        Self {
            vendor_id: None,
            device_id: None,
            class_code: None,
            subclass: None,
            prog_if: None,
        }
    }

    /// Performs the matches operation.
    fn matches(&self, dev: &PciDevice) -> bool {
        if self.vendor_id.is_some_and(|v| dev.vendor_id != v) {
            return false;
        }
        if self.device_id.is_some_and(|d| dev.device_id != d) {
            return false;
        }
        if self.class_code.is_some_and(|c| dev.class_code != c) {
            return false;
        }
        if self.subclass.is_some_and(|s| dev.subclass != s) {
            return false;
        }
        if self.prog_if.is_some_and(|p| dev.prog_if != p) {
            return false;
        }
        true
    }
}

/// Opens read all.
fn open_read_all(path: &str) -> Option<Vec<u8>> {
    const MAX_FILE_BYTES: usize = 256 * 1024;
    let fd = vfs::open(path, OpenFlags::READ).ok()?;
    let mut out = Vec::new();
    let mut chunk = [0u8; 256];
    loop {
        let n = match vfs::read(fd, &mut chunk) {
            Ok(n) => n,
            Err(_) => {
                let _ = vfs::close(fd);
                return None;
            }
        };
        if n == 0 {
            break;
        }
        if out.len().saturating_add(n) > MAX_FILE_BYTES {
            let _ = vfs::close(fd);
            return None;
        }
        out.extend_from_slice(&chunk[..n]);
    }
    let _ = vfs::close(fd);
    Some(out)
}

/// Opens write.
fn open_write(path: &str, bytes: &[u8]) -> bool {
    let fd = match vfs::open(path, OpenFlags::WRITE) {
        Ok(fd) => fd,
        Err(_) => return false,
    };
    let ok = vfs::write(fd, bytes).is_ok();
    let _ = vfs::close(fd);
    ok
}

/// Parses hex u8.
fn parse_hex_u8(s: &str) -> Option<u8> {
    u8::from_str_radix(s.trim_start_matches("0x"), 16).ok()
}

/// Parses hex u16.
fn parse_hex_u16(s: &str) -> Option<u16> {
    u16::from_str_radix(s.trim_start_matches("0x"), 16).ok()
}

/// Parses inventory line.
fn parse_inventory_line(line: &str) -> Option<PciDevice> {
    let mut parts = line.split_whitespace();
    let bdf = parts.next()?;
    let ids = parts.next()?;
    let class_sub = parts.next()?;
    let prog_if = parts.next()?;
    let rev = parts.next()?;
    let irq = parts.next()?;

    let (bus_s, rest) = bdf.split_once(':')?;
    let (dev_s, fun_s) = rest.split_once('.')?;
    let bus = parse_hex_u8(bus_s)?;
    let device = parse_hex_u8(dev_s)?;
    let function = fun_s.parse::<u8>().ok()?;

    let (ven_s, did_s) = ids.split_once(':')?;
    let vendor_id = parse_hex_u16(ven_s)?;
    let device_id = parse_hex_u16(did_s)?;

    let (class_s, sub_s) = class_sub.split_once(':')?;
    let class_code = parse_hex_u8(class_s)?;
    let subclass = parse_hex_u8(sub_s)?;

    let prog_if = parse_hex_u8(prog_if)?;
    let revision = parse_hex_u8(rev)?;
    let interrupt_line = irq.parse::<u8>().unwrap_or(0);

    let mut subsystem_vendor_id = 0u16;
    let mut subsystem_device_id = 0u16;
    if let Some(subsys) = parts.next() {
        if let Some((sv, sd)) = subsys.split_once(':') {
            subsystem_vendor_id = parse_hex_u16(sv).unwrap_or(0);
            subsystem_device_id = parse_hex_u16(sd).unwrap_or(0);
        }
    }

    Some(PciDevice {
        address: PciAddress::new(bus, device, function),
        vendor_id,
        device_id,
        subsystem_vendor_id,
        subsystem_device_id,
        class_code,
        subclass,
        prog_if,
        revision,
        header_type: 0,
        interrupt_line,
        interrupt_pin: 0,
    })
}

/// Performs the all devices from bus service operation.
fn all_devices_from_bus_service() -> Vec<PciDevice> {
    let bytes = match open_read_all("/bus/pci/inventory") {
        Some(b) => b,
        None => return Vec::new(),
    };
    let text = match core::str::from_utf8(&bytes) {
        Ok(s) => s,
        Err(_) => return Vec::new(),
    };
    let mut out = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        if idx == 0 || line.trim().is_empty() {
            continue;
        }
        if let Some(dev) = parse_inventory_line(line) {
            out.push(dev);
        }
    }
    out
}

/// Performs the cfg path operation.
fn cfg_path(addr: PciAddress, offset: u8, width: u8) -> String {
    format!(
        "/bus/pci/cfg/{:02x}:{:02x}.{:x}/{:02x}/{}",
        addr.bus, addr.device, addr.function, offset, width
    )
}

/// Converts address to arch address.
#[cfg(target_arch = "x86_64")]
fn to_arch_addr(addr: PciAddress) -> arch_pci::PciAddress {
    arch_pci::PciAddress::new(addr.bus, addr.device, addr.function)
}

/// Creates a lightweight arch device handle for direct cfg access.
#[cfg(target_arch = "x86_64")]
fn arch_dev_handle(addr: PciAddress) -> arch_pci::PciDevice {
    arch_pci::PciDevice {
        address: to_arch_addr(addr),
        vendor_id: 0,
        device_id: 0,
        class_code: 0,
        subclass: 0,
        prog_if: 0,
        revision: 0,
        header_type: 0,
        interrupt_line: 0,
        interrupt_pin: 0,
    }
}

/// Performs the cfg read operation.
fn cfg_read(addr: PciAddress, offset: u8, width: u8) -> Option<u32> {
    if let Some(bytes) = open_read_all(&cfg_path(addr, offset, width)) {
        let text = core::str::from_utf8(&bytes).ok()?.trim();
        let hex = text.strip_prefix("0x")?;
        return u32::from_str_radix(hex, 16).ok();
    }

    // Early boot fallback when /bus/pci is not available yet.
    #[cfg(target_arch = "x86_64")]
    {
        let dev = arch_dev_handle(addr);
        Some(match width {
            1 => dev.read_config_u8(offset) as u32,
            2 => dev.read_config_u16(offset) as u32,
            4 => dev.read_config_u32(offset),
            _ => return None,
        })
    }
    #[cfg(target_arch = "riscv64")]
    {
        use crate::arch::riscv64::pci;
        Some(match width {
            1 => pci::read_config_u8(addr.bus, addr.device, addr.function, offset) as u32,
            2 => pci::read_config_u16(addr.bus, addr.device, addr.function, offset) as u32,
            4 => pci::read_config_u32(addr.bus, addr.device, addr.function, offset),
            _ => return None,
        })
    }
}

/// Performs the cfg write operation.
fn cfg_write(addr: PciAddress, offset: u8, width: u8, value: u32) -> bool {
    if open_write(&cfg_path(addr, offset, width), &value.to_le_bytes()) {
        return true;
    }

    // Early boot fallback when /bus/pci is not available yet.
    #[cfg(target_arch = "x86_64")]
    {
        let dev = arch_dev_handle(addr);
        match width {
            1 => dev.write_config_u8(offset, value as u8),
            2 => dev.write_config_u16(offset, value as u16),
            4 => dev.write_config_u32(offset, value),
            _ => return false,
        }
        true
    }
    #[cfg(target_arch = "riscv64")]
    {
        use crate::arch::riscv64::pci;
        let aligned = offset & !3;
        let shift = (offset & 3) * 8;
        match width {
            1 | 2 => {
                let bits = (width as u32) * 8;
                if shift as u32 + bits > 32 {
                    return false;
                }
                let mask = ((1u32 << bits) - 1) << shift;
                let old = pci::read_config_u32(addr.bus, addr.device, addr.function, aligned);
                pci::write_config_u32(
                    addr.bus,
                    addr.device,
                    addr.function,
                    aligned,
                    (old & !mask) | ((value << shift) & mask),
                );
            }
            4 => pci::write_config_u32(addr.bus, addr.device, addr.function, aligned, value),
            _ => return false,
        }
        true
    }
}

impl PciDevice {
    /// Reads config u8.
    pub fn read_config_u8(&self, offset: u8) -> u8 {
        cfg_read(self.address, offset, 1).map_or(0, |v| v as u8)
    }

    /// Reads config u16.
    pub fn read_config_u16(&self, offset: u8) -> u16 {
        cfg_read(self.address, offset, 2).map_or(0, |v| v as u16)
    }

    /// Reads config u32.
    pub fn read_config_u32(&self, offset: u8) -> u32 {
        cfg_read(self.address, offset, 4).unwrap_or(0)
    }

    /// Writes config u8.
    pub fn write_config_u8(&self, offset: u8, value: u8) {
        let _ = cfg_write(self.address, offset, 1, value as u32);
    }

    /// Writes config u16.
    pub fn write_config_u16(&self, offset: u8, value: u16) {
        let _ = cfg_write(self.address, offset, 2, value as u32);
    }

    /// Writes config u32.
    pub fn write_config_u32(&self, offset: u8, value: u32) {
        let _ = cfg_write(self.address, offset, 4, value);
    }

    /// Reads config u32 from extended config space (offset >= 0x100).
    pub fn read_config_u32_ext(&self, offset: u16) -> Option<u32> {
        if let Some(bytes) = open_read_all(&format!(
            "/bus/pci/cfg/{:02x}:{:02x}.{:x}/{:02x}/{}",
            self.address.bus, self.address.device, self.address.function, offset, 4
        )) {
            let text = core::str::from_utf8(&bytes).ok()?.trim();
            let hex = text.strip_prefix("0x")?;
            return u32::from_str_radix(hex, 16).ok();
        }
        #[cfg(target_arch = "x86_64")]
        {
            arch_dev_handle(self.address).read_config_u32_ext(offset)
        }
        #[cfg(target_arch = "riscv64")]
        {
            let offset = u8::try_from(offset).ok()?;
            Some(crate::arch::riscv64::pci::read_config_u32(
                self.address.bus,
                self.address.device,
                self.address.function,
                offset,
            ))
        }
    }

    /// Walk the PCI capability linked-list and return the config-space offset
    /// of the capability identified by `cap_id`, or `None` if not found.
    ///
    /// The capability pointer is at offset 0x34 (CAPABILITIES_PTR).  Each
    /// capability header is [cap_id: u8, next_ptr: u8].
    pub fn find_capability(&self, id: u8) -> Option<u8> {
        let status = self.read_config_u16(config::STATUS);
        if status & (1 << 4) == 0 {
            return None; // Capabilities list not supported
        }
        let mut ptr = self.read_config_u8(config::CAPABILITIES_PTR);
        ptr &= 0xFC; // bits 0-1 are reserved
        let mut steps = 0u32;
        while ptr != 0 && steps < 48 {
            steps += 1;
            if ptr < 0x40 {
                return None;
            }
            if self.read_config_u8(ptr) == id {
                return Some(ptr);
            }
            let next = self.read_config_u8(ptr + 1) & 0xFC;
            if next == ptr {
                return None;
            }
            ptr = next;
        }
        None
    }

    /// Returns the config-space offset of the MSI capability, if present.
    pub fn msi_cap_offset(&self) -> Option<u8> {
        self.find_capability(cap_id::MSI)
    }

    /// Returns the config-space offset of the MSI-X capability, if present.
    pub fn msix_cap_offset(&self) -> Option<u8> {
        self.find_capability(cap_id::MSIX)
    }

    /// Reads bar.
    pub fn read_bar(&self, bar_index: u8) -> Option<Bar> {
        if bar_index > 5 {
            return None;
        }
        let offset = config::BAR0 + bar_index * 4;
        let low = self.read_config_u32(offset);
        if low == 0 {
            return None;
        }
        if (low & 1) != 0 {
            return Some(Bar::Io {
                port: (low & 0xFFFF_FFFC) as u16,
            });
        }
        let bar_type = (low >> 1) & 0x3;
        let prefetchable = ((low >> 3) & 1) != 0;
        match bar_type {
            0 => Some(Bar::Memory32 {
                addr: low & 0xFFFF_FFF0,
                prefetchable,
            }),
            2 => {
                if bar_index >= 5 {
                    return None;
                }
                let high = self.read_config_u32(offset + 4);
                Some(Bar::Memory64 {
                    addr: ((high as u64) << 32) | ((low & 0xFFFF_FFF0) as u64),
                    prefetchable,
                })
            }
            _ => None,
        }
    }

    /// Reads bar raw.
    pub fn read_bar_raw(&self, bar_index: u8) -> Option<u64> {
        match self.read_bar(bar_index) {
            Some(Bar::Io { port }) => Some(port as u64),
            Some(Bar::Memory32 { addr, .. }) => Some(addr as u64),
            Some(Bar::Memory64 { addr, .. }) => Some(addr),
            None => None,
        }
    }

    /// Enables bus master.
    pub fn enable_bus_master(&self) {
        let mut cmd = self.read_config_u16(config::COMMAND);
        cmd |= command::BUS_MASTER;
        self.write_config_u16(config::COMMAND, cmd);
    }

    /// Enables memory space.
    pub fn enable_memory_space(&self) {
        let mut cmd = self.read_config_u16(config::COMMAND);
        cmd |= command::MEMORY_SPACE;
        self.write_config_u16(config::COMMAND, cmd);
    }

    /// Enables io space.
    pub fn enable_io_space(&self) {
        let mut cmd = self.read_config_u16(config::COMMAND);
        cmd |= command::IO_SPACE;
        self.write_config_u16(config::COMMAND, cmd);
    }

    /// Subsystem vendor/device IDs (PCI config 0x2C). Returns cached fields
    /// when the inventory provided them, otherwise reads config space once.
    pub fn subsystem_ids(&self) -> (u16, u16) {
        if self.subsystem_vendor_id != 0 || self.subsystem_device_id != 0 {
            return (self.subsystem_vendor_id, self.subsystem_device_id);
        }
        let raw = self.read_config_u32(0x2C);
        ((raw & 0xFFFF) as u16, (raw >> 16) as u16)
    }

    /// Register this PCI function in the global device registry (idempotent).
    pub fn register_device(&self, name: &str) -> Result<Arc<Device>, DeviceError> {
        crate::hardware::driver::apply_quirks(self);
        let (sv, sd) = self.subsystem_ids();
        let dev_id = self.device_id;
        device_registry::get_or_register_pci(
            self.address.bus,
            self.address.device,
            self.address.function,
            self.vendor_id,
            dev_id,
            sv,
            sd,
            self.class_code,
            self.subclass,
            self.prog_if,
            self.revision,
            name,
        )
    }

    /// Claim this PCI function for `driver`. Fails with `AlreadyClaimed` when
    /// another driver already owns (or failed on) the device.
    pub fn claim(&self, driver: &'static str) -> Result<Arc<Device>, DeviceError> {
        let handle = self.register_device(driver)?;
        handle.claim(driver)?;
        Ok(handle)
    }

    /// Mark a previously claimed/attempted device as failed (probe error).
    pub fn fail_claim(&self) {
        device_registry::fail_pci(self.address.bus, self.address.device, self.address.function);
    }
}

/// Performs the all devices operation.
pub fn all_devices() -> Vec<PciDevice> {
    let from_bus = all_devices_from_bus_service();
    if !from_bus.is_empty() {
        return from_bus;
    }

    // Early boot fallback when /bus/pci/inventory is not ready yet.
    #[cfg(target_arch = "x86_64")]
    {
        arch_pci::all_devices()
            .into_iter()
            .map(|d| PciDevice {
                address: PciAddress::new(d.address.bus, d.address.device, d.address.function),
                vendor_id: d.vendor_id,
                device_id: d.device_id,
                subsystem_vendor_id: 0,
                subsystem_device_id: 0,
                class_code: d.class_code,
                subclass: d.subclass,
                prog_if: d.prog_if,
                revision: d.revision,
                header_type: d.header_type,
                interrupt_line: d.interrupt_line,
                interrupt_pin: d.interrupt_pin,
            })
            .collect()
    }
    #[cfg(target_arch = "riscv64")]
    {
        let mut raw = [crate::arch::riscv64::pci::PciDeviceInfo::EMPTY; 256];
        let count = crate::arch::riscv64::pci::enumerate(&mut raw);
        raw[..count]
            .iter()
            .map(|d| PciDevice {
                address: PciAddress::new(d.bus, d.device, d.function),
                vendor_id: d.vendor_id,
                device_id: d.device_id,
                subsystem_vendor_id: 0,
                subsystem_device_id: 0,
                class_code: d.class_code,
                subclass: d.subclass,
                prog_if: d.prog_if,
                revision: d.revision,
                header_type: d.header_type,
                interrupt_line: d.interrupt_line,
                interrupt_pin: d.interrupt_pin,
            })
            .collect::<Vec<_>>()
    }
}

/// Performs the find device operation.
pub fn find_device(vendor_id: u16, device_id: u16) -> Option<PciDevice> {
    all_devices()
        .into_iter()
        .find(|d| d.vendor_id == vendor_id && d.device_id == device_id)
}

/// Performs the find virtio device operation.
pub fn find_virtio_device(device_id: u16) -> Option<PciDevice> {
    find_device(vendor::VIRTIO, device_id)
}

/// Performs the find virtio devices operation.
pub fn find_virtio_devices() -> Vec<PciDevice> {
    find_devices_by_vendor(vendor::VIRTIO)
}

/// Performs the find devices by vendor operation.
pub fn find_devices_by_vendor(vendor_id: u16) -> Vec<PciDevice> {
    all_devices()
        .into_iter()
        .filter(|d| d.vendor_id == vendor_id)
        .collect()
}

/// Performs the find devices by class operation.
pub fn find_devices_by_class(class_code: u8, subclass: u8) -> Vec<PciDevice> {
    all_devices()
        .into_iter()
        .filter(|d| d.class_code == class_code && d.subclass == subclass)
        .collect()
}

/// Performs the probe all operation.
pub fn probe_all(criteria: ProbeCriteria) -> Vec<PciDevice> {
    all_devices()
        .into_iter()
        .filter(|d| criteria.matches(d))
        .filter(|d| {
            !device_registry::is_pci_claimed(d.address.bus, d.address.device, d.address.function)
        })
        .collect()
}

/// Performs the probe first operation.
pub fn probe_first(criteria: ProbeCriteria) -> Option<PciDevice> {
    all_devices()
        .into_iter()
        .filter(|d| criteria.matches(d))
        .find(|d| {
            !device_registry::is_pci_claimed(d.address.bus, d.address.device, d.address.function)
        })
}

/// Performs the invalidate cache operation.
pub fn invalidate_cache() {
    let _ = open_write("/bus/pci/rescan", &[1, 0, 0, 0]);
    #[cfg(target_arch = "x86_64")]
    arch_pci::invalidate_cache();
}
