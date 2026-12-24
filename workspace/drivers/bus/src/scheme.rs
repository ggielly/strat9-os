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

//! Multi-driver VFS scheme served at `/bus/`.
//!
//! Each successfully-initialised bus driver appears as a sub-directory:
//!
//! ```text
//! /bus/                     -> list of registered driver names + pci/
//! /bus/pci/inventory        -> PCI device table
//! /bus/pci/count            -> number of PCI devices
//! /bus/pci/rescan           -> (write-only) refresh PCI cache
//! /bus/pci/find/<vid>/<did> -> find devices by vendor/device
//! /bus/pci/cfg/<b:d.f>/<off>/<w>  -> raw PCI config read
//! /bus/<driver>/            -> driver info (compatible, errors, …)
//! /bus/<driver>/status      -> driver status
//! /bus/<driver>/error_count -> driver error count
//! /bus/<driver>/reg/<hex>   -> read/write a driver register
//!                              (NOTE: on software-defined buses without a
//!                              register file, e.g. `moxtet`, `reg/<idx>` is
//!                              a logical slot index, not an MMIO offset :
//!                              see `moxtet::Moxtet` docs)
//! /bus/<driver>/<child>     -> child-device info (if the driver reports any)
//! ```

use alloc::{boxed::Box, collections::BTreeMap, format, string::String, vec::Vec};
use strat9_syscall::{
    call,
    data::{
        DT_DIR, DT_REG, IPC_FILE_FLAG_DIRECTORY, IpcMessage, OPCODE_CLOSE, OPCODE_OPEN,
        OPCODE_READ, OPCODE_READDIR, OPCODE_STAT, OPCODE_WRITE, OpenRequest, PCI_MATCH_DEVICE_ID,
        PCI_MATCH_VENDOR_ID, PciAddress, PciDeviceInfo, PciProbeCriteria, StatReply,
        parse_stat_request,
    },
    error::{EBADF, EINVAL, EIO, ENOENT, ENOMEM, ENOSYS, ENOTDIR},
};

use crate::BusDriver;

/// Upper bound on simultaneously open handles.
/// Prevents a single client from exhausting server memory by opening
/// handles in a loop without closing them (DoS on the scheme server).
const MAX_OPEN_HANDLES: usize = 256;

/// Max simultaneously open handles **per sender**.
/// Without it, one client could fill the global table and starve all
/// others out of the scheme server.
const MAX_HANDLES_PER_SENDER: usize = 64;

/// Upper bound on cached `pci/find` results.
///
/// The `(vendor, device)` key space is 2^32: without a cap, a client
/// reading many distinct find paths would grow the cache unboundedly
/// (memory-exhaustion DoS on the scheme server).
const MAX_FIND_CACHE_ENTRIES: usize = 64;

// VFS scheme opcodes and typed request parsers: re-exported from strat9-abi
// via strat9-syscall (single source of truth for the wire contract).
const STATUS_OK: u32 = 0;

/// Fixed reply prologue of a READ reply: `status` (4) + `count` (4).
const READ_HEADER_SIZE: usize = 8;
/// Fixed reply prologue of a READDIR reply: `status` (4) + `next_cursor`
/// (2) + `count` (1) + `size` (1), written at payload offsets 0..8.
const READDIR_HEADER_SIZE: usize = 8;
/// Max inline data bytes carried by a READ reply:
/// full payload minus the `status`/`count` prefix.
const READ_DATA_CAPACITY: usize = IpcMessage::PAYLOAD_CAPACITY - READ_HEADER_SIZE;
/// Max bytes usable for readdir entries: full payload minus the fixed
/// reply prologue (`next_cursor` + `count` + `size`, written at 4..8).
const READDIR_DATA_CAPACITY: usize = IpcMessage::PAYLOAD_CAPACITY - READDIR_HEADER_SIZE;

// === Path constants ========================================================

/// Driver-specific paths (relative to the driver prefix).
const DRV_STATUS: &str = "status";
const DRV_ERROR_COUNT: &str = "error_count";
const DRV_SUSPEND: &str = "suspend";
const DRV_RESUME: &str = "resume";
const DRV_REG_PREFIX: &str = "reg/";
const DRV_FIREWALL_DIR: &str = "firewall";
const DRV_FIREWALL_INFO: &str = "firewall/info";
const FIREWALL_GRANT_PREFIX: &str = "firewall/grant/";
const FIREWALL_RELEASE_PREFIX: &str = "firewall/release/";

/// Top-level paths.
const PCI_PREFIX: &str = "pci";

// === Handle ================================================================

enum HandleKind {
    /// Root : listing drivers + pci.
    Root,
    /// PCI sub-tree.
    Pci(String),
    /// A specific driver, with an optional sub-path.
    Driver { driver_idx: usize, sub_path: String },
}

impl Clone for HandleKind {
    fn clone(&self) -> Self {
        match self {
            HandleKind::Root => HandleKind::Root,
            HandleKind::Pci(p) => HandleKind::Pci(p.clone()),
            HandleKind::Driver {
                driver_idx,
                sub_path,
            } => HandleKind::Driver {
                driver_idx: *driver_idx,
                sub_path: sub_path.clone(),
            },
        }
    }
}

/// `(seconds, nanoseconds)` of `CLOCK_REALTIME`; `(0, 0)` when the clock is
/// unavailable (e.g. host-side tests).
type Stamp = (i64, u32);

fn clock_now() -> Stamp {
    let mut ts = strat9_syscall::data::TimeSpec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    match call::clock_gettime(0, &mut ts) {
        Ok(_) => (ts.tv_sec, ts.tv_nsec.clamp(0, 999_999_999) as u32),
        Err(_) => (0, 0),
    }
}

struct OpenHandle {
    kind: HandleKind,
    /// When the handle was opened (reported as the change time).
    opened_at: Stamp,
    /// Last read / readdir on this handle (reported as the access time).
    last_access: core::cell::Cell<Stamp>,
    /// PID/TID of the process that opened this handle.
    ///
    /// All subsequent operations on the handle must come from the same
    /// sender; any other sender gets `EBADF`. Without this check, any
    /// process that guesses a `file_id` could read driver registers or
    /// write PCI config across processes.
    owner: u64,
}

// === Server ================================================================

pub struct BusSchemeServer {
    drivers: Vec<(String, Box<dyn BusDriver>)>,
    port_handle: u64,
    handles: BTreeMap<u64, OpenHandle>,
    /// When the server started: the change time of the (static) tree.
    started_at: Stamp,
    next_id: u64,
    pci_cache: Vec<PciDeviceInfo>,
    /// Rendered `pci/find/<vid>/<did>` results, keyed by (vendor, device).
    ///
    /// Each read of a find file used to re-run the `pci_enum` syscall and
    /// re-render the whole listing; sequential reads of a long result were
    /// O(reads × devices). The cache is invalidated on every rescan so
    /// results stay coherent with `pci/inventory`.
    find_cache: BTreeMap<(u16, u16), Vec<u8>>,
    /// Driver-name → index into `drivers`, built once at construction.
    ///
    /// Path resolution is O(log n) instead of a linear scan over all
    /// driver names on every open/existence check : significant with the
    /// 100–1000 drivers this server is expected to host.
    name_to_idx: BTreeMap<String, usize>,
}

impl BusSchemeServer {
    /// Creates a new instance.
    pub fn new(drivers: Vec<(String, Box<dyn BusDriver>)>, port_handle: u64) -> Self {
        let name_to_idx = drivers
            .iter()
            .enumerate()
            .map(|(i, (name, _))| (name.clone(), i))
            .collect();
        Self {
            drivers,
            port_handle,
            handles: BTreeMap::new(),
            started_at: clock_now(),
            next_id: 1,
            pci_cache: Vec::new(),
            find_cache: BTreeMap::new(),
            name_to_idx,
        }
    }

    // === PCI cache (shared) =================================================

    /// Performs the refresh pci cache operation.
    ///
    /// Returns `Ok(count)` with the number of devices found, or `Err(())` if the
    /// underlying `pci_enum` syscall failed (cache remains unchanged).
    pub fn refresh_pci_cache(&mut self) -> Result<usize, ()> {
        let criteria = PciProbeCriteria {
            match_flags: 0,
            vendor_id: 0,
            device_id: 0,
            class_code: 0,
            subclass: 0,
            prog_if: 0,
            _reserved: 0,
        };
        let mut buf = alloc::vec![PciDeviceInfo {
            address: PciAddress {
                bus: 0,
                device: 0,
                function: 0,
                _reserved: 0,
            },
            vendor_id: 0,
            device_id: 0,
            class_code: 0,
            subclass: 0,
            prog_if: 0,
            revision: 0,
            header_type: 0,
            interrupt_line: 0,
            interrupt_pin: 0,
            _reserved: 0,
        }; 256];
        match call::pci_enum(&criteria, &mut buf) {
            Ok(n) => {
                let count = n.min(buf.len());
                self.pci_cache.clear();
                self.pci_cache.extend_from_slice(&buf[..count]);
                // Cached find results are stale as soon as the device
                // list changes.
                self.find_cache.clear();
                Ok(self.pci_cache.len())
            }
            Err(_) => Err(()),
        }
    }

    // === Reply helpers =====================================================

    fn ok_reply(sender: u64) -> IpcMessage {
        IpcMessage::status_reply(sender, STATUS_OK)
    }

    fn err_reply(sender: u64, code: usize) -> IpcMessage {
        IpcMessage::status_reply(sender, code as u32)
    }

    fn alloc_id(&mut self) -> Option<u64> {
        let id = self.next_id;
        // Never wrap: reusing ids after u64::MAX could alias handles that
        // are still open. Fail cleanly instead.
        if id == u64::MAX {
            return None;
        }
        self.next_id = id + 1;
        Some(id)
    }

    // === Path resolution ===================================================

    /// Count open handles belonging to `sender`.
    fn count_handles_of(&self, sender: u64) -> usize {
        self.handles.values().filter(|h| h.owner == sender).count()
    }

    /// Split a normalised path into a driver index + sub-path, or detect PCI / root.
    fn resolve_driver_path<'a>(&self, path: &'a str) -> Option<(usize, &'a str)> {
        let (first, rest) = path.split_once('/').unwrap_or((path, ""));
        let idx = *self.name_to_idx.get(first)?;
        Some((idx, rest))
    }

    fn is_pci_path(path: &str) -> bool {
        path == PCI_PREFIX || path.starts_with("pci/")
    }

    // === Path existence ===================================================

    fn path_exists(&self, path: &str) -> bool {
        // Root is always valid
        if path.is_empty() {
            return true;
        }
        // PCI paths: strictly validate the sub-path instead of accepting
        // anything under `pci/` : otherwise opening `/bus/pci/<junk>`
        // succeeds and burns a handle on a path that can only answer
        // "unknown".
        if Self::is_pci_path(path) {
            return match path {
                PCI_PREFIX | "pci/inventory" | "pci/count" | "pci/rescan" | "pci/find"
                | "pci/cfg" => true,
                p if p.starts_with("pci/find/") => BusSchemeServer::parse_find_path(p).is_some(),
                p if p.starts_with("pci/cfg/") => BusSchemeServer::parse_cfg_path(p).is_some(),
                _ => false,
            };
        }
        // Driver paths
        if let Some((idx, sub)) = self.resolve_driver_path(path) {
            if sub.is_empty()
                || sub == DRV_STATUS
                || sub == DRV_ERROR_COUNT
                || sub == DRV_SUSPEND
                || sub == DRV_RESUME
            {
                return true;
            }
            if sub.starts_with(DRV_REG_PREFIX) {
                return BusSchemeServer::parse_reg_offset(sub).is_some();
            }
            // Firewall capability paths (only when the driver implements it).
            if sub == DRV_FIREWALL_INFO {
                return self.drivers[idx].1.as_firewall().is_some();
            }
            if sub.starts_with(FIREWALL_GRANT_PREFIX) || sub.starts_with(FIREWALL_RELEASE_PREFIX) {
                return self.drivers[idx].1.as_firewall().is_some()
                    && Self::parse_firewall_id(sub).is_some();
            }
            // Child device check
            if self.drivers[idx].1.children().iter().any(|c| c.name == sub) {
                return true;
            }
            return false;
        }
        false
    }

    fn parse_reg_offset(path: &str) -> Option<usize> {
        let reg_str = path.strip_prefix(DRV_REG_PREFIX)?;
        BusSchemeServer::parse_hex_usize(reg_str)
    }

    /// Parse an unsigned hex value, rejecting inputs `from_str_radix`
    /// would otherwise accept:
    /// - sign prefixes (`"+1f"`, `"-1f"`),
    /// - repeated `0x` prefixes (`"0x0x10"`, previously stripped in a loop).
    fn parse_hex_usize(s: &str) -> Option<usize> {
        let digits = s.strip_prefix("0x").unwrap_or(s);
        if digits.is_empty() || digits.starts_with(['+', '-']) {
            return None;
        }
        usize::from_str_radix(digits, 16).ok()
    }

    fn parse_hex_u8(s: &str) -> Option<u8> {
        BusSchemeServer::parse_hex_usize(s)?.try_into().ok()
    }

    fn parse_hex_u16(s: &str) -> Option<u16> {
        BusSchemeServer::parse_hex_usize(s)?.try_into().ok()
    }

    /// Parses the peripheral id of a `firewall/<grant|release>/<id>` path.
    fn parse_firewall_id(sub_path: &str) -> Option<u32> {
        let id_str = sub_path
            .strip_prefix(FIREWALL_GRANT_PREFIX)
            .or_else(|| sub_path.strip_prefix(FIREWALL_RELEASE_PREFIX))?;
        BusSchemeServer::parse_hex_usize(id_str).and_then(|v| u32::try_from(v).ok())
    }

    // === Open ================================================================

    fn handle_open(&mut self, sender: u64, payload: &[u8]) -> IpcMessage {
        // Typed ABI parse: prefix bounds, path bounds and UTF-8 are all
        // validated in one place instead of hand-rolled offsets here.
        let (_flags, raw_path) = match OpenRequest::parse(payload) {
            Some(parsed) => parsed,
            None => return Self::err_reply(sender, EINVAL),
        };
        if raw_path.len() > IpcMessage::OPEN_INLINE_CAPACITY {
            return Self::err_reply(sender, EINVAL);
        }
        let path = match BusSchemeServer::normalize_path(raw_path) {
            Some(p) => p,
            // `..` escaping the namespace root.
            None => return Self::err_reply(sender, EINVAL),
        };
        if !self.path_exists(&path) {
            return Self::err_reply(sender, ENOENT);
        }

        if self.handles.len() >= MAX_OPEN_HANDLES
            || self.count_handles_of(sender) >= MAX_HANDLES_PER_SENDER
        {
            return Self::err_reply(sender, ENOMEM);
        }
        let file_id = match self.alloc_id() {
            Some(id) => id,
            // Handle id space exhausted.
            None => return Self::err_reply(sender, ENOMEM),
        };
        let is_dir;
        let kind = if path.is_empty() {
            is_dir = true;
            HandleKind::Root
        } else if Self::is_pci_path(&path) {
            // `path.is_empty()` is unreachable here: the Root branch above
            // already handles it.
            is_dir = path == PCI_PREFIX || path == "pci/find" || path == "pci/cfg";
            HandleKind::Pci(path)
        } else if let Some((idx, sub)) = self.resolve_driver_path(&path) {
            is_dir = sub.is_empty();
            HandleKind::Driver {
                driver_idx: idx,
                sub_path: String::from(sub),
            }
        } else {
            return Self::err_reply(sender, ENOENT);
        };

        self.handles.insert(file_id, {
            let now = clock_now();
            OpenHandle {
                kind,
                opened_at: now,
                last_access: core::cell::Cell::new(now),
                owner: sender,
            }
        });

        let mut reply = Self::ok_reply(sender);
        reply.payload[4..12].copy_from_slice(&file_id.to_le_bytes());
        reply.payload[12..20].copy_from_slice(&0u64.to_le_bytes());
        reply.payload[20..24]
            .copy_from_slice(&(if is_dir { IPC_FILE_FLAG_DIRECTORY } else { 0 }).to_le_bytes());
        reply
    }

    // === Read ================================================================

    fn handle_read(&mut self, sender: u64, payload: &[u8]) -> IpcMessage {
        let file_id = u64::from_le_bytes(payload[0..8].try_into().unwrap());
        let offset = u64::from_le_bytes(payload[8..16].try_into().unwrap());

        // Copy the kind out of the map so the borrow is released before
        // content generation (which may mutate the find cache).
        let handle_kind = match self.handles.get(&file_id) {
            Some(h) if h.owner == sender => Some(h.kind.clone()),
            _ => None,
        };
        let Some(kind) = handle_kind else {
            return Self::err_reply(sender, EBADF);
        };
        if let Some(h) = self.handles.get(&file_id) {
            h.last_access.set(clock_now());
        }

        let content = self.generate_read_content(&kind, offset as usize);
        // Use the full remaining payload capacity (240 - 8 header bytes),
        // not an arbitrary cap: each wasted byte costs one extra IPC
        // round-trip per read.
        let max = READ_DATA_CAPACITY;
        let n = content.len().min(max);

        let mut reply = Self::ok_reply(sender);
        reply.payload[4..8].copy_from_slice(&(n as u32).to_le_bytes());
        reply.payload[8..8 + n].copy_from_slice(&content[..n]);
        reply
    }

    fn generate_read_content(&mut self, kind: &HandleKind, offset: usize) -> Vec<u8> {
        let data = match kind {
            HandleKind::Root => {
                let mut s = format!("drivers registered: {}\n", self.drivers.len());
                for (name, d) in &self.drivers {
                    s.push_str(&format!("  {} (compat: {:?})\n", name, d.compatible()));
                }
                s.into_bytes()
            }
            HandleKind::Pci(path) => self.read_pci_content(path),
            HandleKind::Driver {
                driver_idx,
                sub_path,
            } => {
                let driver = &self.drivers[*driver_idx].1;
                let name = &self.drivers[*driver_idx].0;
                self.read_driver_content(driver, name, sub_path)
            }
        };

        if offset >= data.len() {
            Vec::new()
        } else {
            data[offset..].to_vec()
        }
    }

    fn read_pci_content(&mut self, path: &str) -> Vec<u8> {
        match path {
            "" | PCI_PREFIX => b"inventory\ncount\nrescan\nfind\ncfg\n".to_vec(),
            "pci/find" => b"usage: /bus/pci/find/<vendor>/<device>\n".to_vec(),
            "pci/cfg" => b"usage: /bus/pci/cfg/<bb:dd.f>/<offset>/<width>\n".to_vec(),
            "pci/inventory" => self.render_inventory(),
            "pci/count" => format!("{}\n", self.pci_cache.len()).into_bytes(),
            path if path.starts_with("pci/find/") => {
                let Some((vendor_id, device_id)) = BusSchemeServer::parse_find_path(path) else {
                    return b"invalid path\n".to_vec();
                };
                // Serve repeated/sequential reads from the cache; the
                // syscall runs once per (vendor, device) until the next
                // rescan.
                if let Some(cached) = self.find_cache.get(&(vendor_id, device_id)) {
                    return cached.clone();
                }
                let criteria = PciProbeCriteria {
                    match_flags: PCI_MATCH_VENDOR_ID | PCI_MATCH_DEVICE_ID,
                    vendor_id,
                    device_id,
                    class_code: 0,
                    subclass: 0,
                    prog_if: 0,
                    _reserved: 0,
                };
                let mut matches = alloc::vec![PciDeviceInfo {
                    address: PciAddress {
                        bus: 0,
                        device: 0,
                        function: 0,
                        _reserved: 0,
                    },
                    vendor_id: 0,
                    device_id: 0,
                    class_code: 0,
                    subclass: 0,
                    prog_if: 0,
                    revision: 0,
                    header_type: 0,
                    interrupt_line: 0,
                    interrupt_pin: 0,
                    _reserved: 0,
                }; 64];
                let rendered = match call::pci_enum(&criteria, &mut matches) {
                    Ok(n) => {
                        let mut out = alloc::vec::Vec::new();
                        for d in matches.into_iter().take(n) {
                            let line = format!(
                                "{:02x}:{:02x}.{} {:04x}:{:04x}\n",
                                d.address.bus,
                                d.address.device,
                                d.address.function,
                                d.vendor_id,
                                d.device_id
                            );
                            out.extend_from_slice(line.as_bytes());
                        }
                        if out.is_empty() {
                            b"none\n".to_vec()
                        } else {
                            out
                        }
                    }
                    Err(_) => b"error\n".to_vec(),
                };
                // Cache successful queries only: errors and invalid paths
                // stay uncached so transient failures are retried.
                if rendered != b"error\n" {
                    // Bound the cache: evict the smallest key when full.
                    if self.find_cache.len() >= MAX_FIND_CACHE_ENTRIES {
                        if let Some(first) = self.find_cache.keys().next().copied() {
                            self.find_cache.remove(&first);
                        }
                    }
                    self.find_cache
                        .insert((vendor_id, device_id), rendered.clone());
                }
                rendered
            }
            path if path.starts_with("pci/cfg/") => {
                let Some((addr, reg, width)) = BusSchemeServer::parse_cfg_path(path) else {
                    return b"invalid path\n".to_vec();
                };
                match call::pci_cfg_read(&addr, reg, width) {
                    Ok(v) => format!("0x{:08x}\n", v as u32).into_bytes(),
                    Err(_) => b"error\n".to_vec(),
                }
            }
            _ => b"unknown\n".to_vec(),
        }
    }

    fn read_driver_content(
        &self,
        driver: &Box<dyn BusDriver>,
        name: &str,
        sub_path: &str,
    ) -> Vec<u8> {
        match sub_path {
            "" => {
                let mut s = format!("driver: {}\n", name);
                for c in driver.compatible() {
                    s.push_str(&format!("compatible: {}\n", c));
                }
                s.push_str(&format!("errors: {}\n", driver.error_count()));
                s.into_bytes()
            }
            DRV_STATUS => {
                format!("driver: {}\nerrors: {}\n", name, driver.error_count()).into_bytes()
            }
            DRV_ERROR_COUNT => format!("{}\n", driver.error_count()).into_bytes(),
            s if s.starts_with(DRV_REG_PREFIX) => {
                if let Some(reg_offset) = BusSchemeServer::parse_reg_offset(s) {
                    match driver.read_reg(reg_offset) {
                        Ok(val) => format!("0x{:08x}\n", val).into_bytes(),
                        Err(_) => b"error\n".to_vec(),
                    }
                } else {
                    b"invalid register\n".to_vec()
                }
            }
            DRV_FIREWALL_INFO => match driver.as_firewall() {
                Some(fw) => format!(
                    "type: {:?}\nmax_entries: {}\n",
                    fw.firewall_type(),
                    fw.max_entries()
                )
                .into_bytes(),
                None => b"no firewall capability\n".to_vec(),
            },
            child_name => {
                // Child device info
                if let Some(child) = driver.children().iter().find(|c| c.name == child_name) {
                    format!(
                        "name: {}\nbase: 0x{:x}\nsize: {}\n",
                        child.name, child.base_addr, child.size
                    )
                    .into_bytes()
                } else {
                    b"unknown\n".to_vec()
                }
            }
        }
    }

    // === Write ================================================================

    fn handle_write(&mut self, sender: u64, payload: &[u8]) -> IpcMessage {
        let file_id = u64::from_le_bytes(payload[0..8].try_into().unwrap());
        let len = u16::from_le_bytes([payload[16], payload[17]]) as usize;

        let kind = match self.handles.get(&file_id) {
            Some(h) if h.owner == sender => &h.kind,
            _ => return Self::err_reply(sender, EBADF),
        };

        if len > IpcMessage::WRITE_INLINE_CAPACITY {
            return Self::err_reply(sender, EINVAL);
        }

        match kind {
            HandleKind::Pci(path) if *path == "pci/rescan" => {
                if self.refresh_pci_cache().is_err() {
                    return Self::err_reply(sender, EIO);
                }
            }
            HandleKind::Pci(path) if path.starts_with("pci/cfg/") => {
                let Some((addr, reg, width)) = BusSchemeServer::parse_cfg_path(path) else {
                    return Self::err_reply(sender, EINVAL);
                };
                if len < 4 {
                    return Self::err_reply(sender, EINVAL);
                }
                let val = u32::from_le_bytes([payload[18], payload[19], payload[20], payload[21]]);
                if call::pci_cfg_write(&addr, reg, width, val).is_err() {
                    return Self::err_reply(sender, EINVAL);
                }
            }
            HandleKind::Driver {
                driver_idx,
                sub_path,
            } if sub_path == DRV_SUSPEND => {
                if self.drivers[*driver_idx].1.suspend().is_err() {
                    return Self::err_reply(sender, EIO);
                }
            }
            HandleKind::Driver {
                driver_idx,
                sub_path,
            } if sub_path.starts_with(FIREWALL_GRANT_PREFIX)
                || sub_path.starts_with(FIREWALL_RELEASE_PREFIX) =>
            {
                let grant = sub_path.starts_with(FIREWALL_GRANT_PREFIX);
                let Some(fw_id) = Self::parse_firewall_id(sub_path) else {
                    return Self::err_reply(sender, EINVAL);
                };
                let Some(fw) = self.drivers[*driver_idx].1.as_firewall() else {
                    return Self::err_reply(sender, ENOSYS);
                };
                let res = if grant {
                    fw.grant_access(fw_id)
                } else {
                    fw.release_access(fw_id)
                };
                if res.is_err() {
                    // InvalidArgument for bad ids, PermissionDenied for
                    // secure/already-locked peripherals: surface as EINVAL.
                    return Self::err_reply(sender, EINVAL);
                }
            }
            HandleKind::Driver {
                driver_idx,
                sub_path,
            } if sub_path == DRV_RESUME => {
                if self.drivers[*driver_idx].1.resume().is_err() {
                    return Self::err_reply(sender, EIO);
                }
            }
            HandleKind::Driver {
                driver_idx,
                sub_path,
            } if sub_path.starts_with(DRV_REG_PREFIX) => {
                let Some(reg_offset) = BusSchemeServer::parse_reg_offset(sub_path) else {
                    return Self::err_reply(sender, EINVAL);
                };
                if len < 4 {
                    return Self::err_reply(sender, EINVAL);
                }
                let val = u32::from_le_bytes([payload[18], payload[19], payload[20], payload[21]]);
                if self.drivers[*driver_idx]
                    .1
                    .write_reg(reg_offset, val)
                    .is_err()
                {
                    return Self::err_reply(sender, EINVAL);
                }
            }
            _ => return Self::err_reply(sender, ENOSYS),
        }

        let mut reply = Self::ok_reply(sender);
        reply.payload[4..8].copy_from_slice(&(len as u32).to_le_bytes());
        reply
    }

    // === Close ================================================================

    fn handle_close(&mut self, sender: u64, payload: &[u8]) -> IpcMessage {
        let file_id = u64::from_le_bytes(payload[0..8].try_into().unwrap());
        // Only the owner may close its own handle; a foreign close attempt
        // must not destroy another client's handle.
        if matches!(self.handles.get(&file_id), Some(h) if h.owner == sender)
            && self.handles.remove(&file_id).is_some()
        {
            Self::ok_reply(sender)
        } else {
            Self::err_reply(sender, EBADF)
        }
    }

    // === Read dir ================================================================

    fn handle_readdir(&self, sender: u64, payload: &[u8]) -> IpcMessage {
        let file_id = u64::from_le_bytes(payload[0..8].try_into().unwrap());
        let handle = match self.handles.get(&file_id) {
            Some(h) if h.owner == sender => h,
            _ => return Self::err_reply(sender, EBADF),
        };
        handle.last_access.set(clock_now());

        let entries: Vec<(u64, u8, String)> = match &handle.kind {
            HandleKind::Root => {
                let mut e = alloc::vec![(1u64, DT_DIR, String::from(PCI_PREFIX))];
                for (i, (name, _)) in self.drivers.iter().enumerate() {
                    e.push(((i + 2) as u64, DT_DIR, name.clone()));
                }
                e
            }
            HandleKind::Pci(path) => match path.as_str() {
                "" | PCI_PREFIX => alloc::vec![
                    (4u64, DT_REG, String::from("inventory")),
                    (5u64, DT_REG, String::from("count")),
                    (6u64, DT_REG, String::from("rescan")),
                    (7u64, DT_DIR, String::from("find")),
                    (8u64, DT_DIR, String::from("cfg")),
                ],
                "pci/find" | "pci/cfg" => alloc::vec![],
                _ => return Self::err_reply(sender, ENOTDIR),
            },
            HandleKind::Driver {
                driver_idx,
                sub_path,
            } if sub_path.is_empty() => {
                let driver = &self.drivers[*driver_idx].1;
                let mut e = alloc::vec![
                    (1u64, DT_REG, String::from(DRV_STATUS)),
                    (2u64, DT_REG, String::from(DRV_ERROR_COUNT)),
                    (3u64, DT_REG, String::from(DRV_SUSPEND)),
                    (4u64, DT_REG, String::from(DRV_RESUME)),
                ];
                if driver.as_firewall().is_some() {
                    e.push((5u64, DT_DIR, String::from(DRV_FIREWALL_DIR)));
                }
                for (i, child) in driver.children().iter().enumerate() {
                    e.push(((i + 6) as u64, DT_REG, child.name.clone()));
                }
                e
            }
            HandleKind::Driver {
                driver_idx,
                sub_path,
            } if sub_path == DRV_FIREWALL_DIR => {
                let _ = self.drivers[*driver_idx].1.as_firewall();
                alloc::vec![
                    (1u64, DT_REG, String::from("info")),
                    (2u64, DT_DIR, String::from("grant")),
                    (3u64, DT_DIR, String::from("release")),
                ]
            }
            _ => return Self::err_reply(sender, ENOTDIR),
        };

        let mut reply = Self::ok_reply(sender);
        let cursor = u16::from_le_bytes([payload[8], payload[9]]) as usize;
        if cursor >= entries.len() && !entries.is_empty() {
            reply.payload[4..6].copy_from_slice(&u16::MAX.to_le_bytes());
            reply.payload[6] = 0;
            reply.payload[7] = 0;
            return reply;
        }

        let mut offset = 8usize;
        let mut count = 0u8;
        let mut next_cursor = u16::MAX;
        let mut index = cursor;

        for (ino, file_type, name) in &entries[cursor..] {
            let name_bytes = name.as_bytes();
            let entry_size = 10 + name_bytes.len();
            // Fill the whole payload (entries start at offset 8).
            if offset + entry_size > IpcMessage::PAYLOAD_CAPACITY {
                next_cursor = index.min(u16::MAX as usize) as u16;
                break;
            }
            reply.payload[offset..offset + 8].copy_from_slice(&ino.to_le_bytes());
            reply.payload[offset + 8] = *file_type;
            reply.payload[offset + 9] = name_bytes.len() as u8;
            let end = offset + 10 + name_bytes.len();
            reply.payload[offset + 10..end].copy_from_slice(name_bytes);
            offset = end;
            // With a 240-byte payload and >= 10 bytes per entry, count can
            // never exceed 24: the u8 field cannot overflow.
            count += 1;
            index += 1;
        }

        reply.payload[4..6].copy_from_slice(&next_cursor.to_le_bytes());
        reply.payload[6] = count;
        reply.payload[7] = (offset - READDIR_HEADER_SIZE) as u8;
        reply
    }

    // === Stat ================================================================

    /// `OPCODE_STAT`: metadata for an open handle.
    ///
    /// Directory-ness mirrors `handle_open`/`handle_readdir`; everything under
    /// `/bus` is read-only except the driver control files.
    fn handle_stat(&self, sender: u64, payload: &[u8]) -> IpcMessage {
        let Some(file_id) = parse_stat_request(payload) else {
            return Self::err_reply(sender, EINVAL);
        };
        let handle = match self.handles.get(&file_id) {
            Some(h) if h.owner == sender => h,
            _ => return Self::err_reply(sender, EBADF),
        };
        let (is_dir, writable) = match &handle.kind {
            HandleKind::Root => (true, false),
            HandleKind::Pci(p) => (
                p == PCI_PREFIX || p == "pci/find" || p == "pci/cfg",
                p == "pci/rescan",
            ),
            HandleKind::Driver { sub_path, .. } => (
                sub_path.is_empty() || sub_path == DRV_FIREWALL_DIR,
                sub_path == DRV_SUSPEND || sub_path == DRV_RESUME,
            ),
        };
        let mode = match (is_dir, writable) {
            (true, _) => 0o040555u32,
            (false, true) => 0o100644,
            (false, false) => 0o100444,
        };
        // Directories only change when drivers are (un)registered, i.e. at
        // server start; files are rendered live on every read.
        let now = clock_now();
        let mtime = if is_dir { self.started_at } else { now };
        let atime = handle.last_access.get();
        let ctime = self.started_at.min(handle.opened_at);
        let mut reply = Self::ok_reply(sender);
        StatReply {
            status: 0,
            mode,
            nlink: if is_dir { 2 } else { 1 },
            uid: 0,
            gid: 0,
            blksize: 4096,
            ino: file_id,
            size: 0,
            blocks: 0,
            atime: atime.0,
            mtime: mtime.0,
            ctime: ctime.0,
            atime_nsec: atime.1,
            mtime_nsec: mtime.1,
            ctime_nsec: ctime.1,
        }
        .encode_into(&mut reply.payload);
        reply
    }

    // === Serve ================================================================

    /// Dispatches one request and returns the reply message.
    ///
    /// Public so that the scheme contract can be exercised by host-side
    /// integration tests without a live kernel IPC transport.
    pub fn dispatch(&mut self, msg_type: u32, sender: u64, payload: &[u8]) -> IpcMessage {
        let mut payload_buf = [0u8; IpcMessage::PAYLOAD_CAPACITY];
        let n = payload.len().min(payload_buf.len());
        payload_buf[..n].copy_from_slice(&payload[..n]);
        match msg_type {
            OPCODE_OPEN => self.handle_open(sender, &payload_buf),
            OPCODE_READ => self.handle_read(sender, &payload_buf),
            OPCODE_WRITE => self.handle_write(sender, &payload_buf),
            OPCODE_CLOSE => self.handle_close(sender, &payload_buf),
            OPCODE_READDIR => self.handle_readdir(sender, &payload_buf),
            OPCODE_STAT => self.handle_stat(sender, &payload_buf),
            _ => Self::err_reply(sender, ENOSYS),
        }
    }

    /// Performs the serve operation.
    pub fn serve(&mut self) -> ! {
        loop {
            let mut msg = IpcMessage::new(0);
            if call::ipc_recv(self.port_handle as usize, &mut msg).is_err() {
                let _ = call::sched_yield();
                continue;
            }

            let reply = self.dispatch(msg.msg_type, msg.sender, &msg.payload);
            let _ = call::ipc_reply(&reply);
        }
    }

    // === Static helpers ========================================================

    /// Normalise a client-supplied path for the `/bus` namespace:
    /// - collapses repeated `/`,
    /// - drops `.` segments,
    /// - resolves `..` lexically (returns `None` if it escapes the root).
    ///
    /// The root is the empty string. Without this, a path such as
    /// `pci/../<driver>/reg/x` could bypass naive prefix matching if
    /// sub-tree resolution ever becomes recursive.
    fn normalize_path(path: &str) -> Option<String> {
        let mut segments: Vec<&str> = Vec::new();
        for seg in path.split('/') {
            match seg {
                "" | "." => {}
                ".." => {
                    segments.pop()?;
                }
                s => segments.push(s),
            }
        }
        Some(segments.join("/"))
    }

    fn parse_pci_bdf(s: &str) -> Option<PciAddress> {
        let (bus_s, rest) = s.split_once(':')?;
        let (dev_s, fun_s) = rest.split_once('.')?;
        let bus = BusSchemeServer::parse_hex_u8(bus_s)?;
        let device = BusSchemeServer::parse_hex_u8(dev_s)?;
        let function = BusSchemeServer::parse_hex_u8(fun_s)?;
        if device > 31 || function > 7 {
            return None;
        }
        Some(PciAddress {
            bus,
            device,
            function,
            _reserved: 0,
        })
    }

    fn parse_cfg_path(path: &str) -> Option<(PciAddress, u8, u8)> {
        let mut parts = path.strip_prefix("pci/cfg/")?.split('/');
        let bdf = parts.next()?;
        let off = parts.next()?;
        let width = parts.next()?;
        if parts.next().is_some() {
            return None;
        }
        let addr = BusSchemeServer::parse_pci_bdf(bdf)?;
        let offset = BusSchemeServer::parse_hex_u8(off)?;
        let width = match width {
            "1" => 1u8,
            "2" => 2u8,
            "4" => 4u8,
            _ => return None,
        };
        Some((addr, offset, width))
    }

    fn parse_find_path(path: &str) -> Option<(u16, u16)> {
        let mut parts = path.strip_prefix("pci/find/")?.split('/');
        let ven = BusSchemeServer::parse_hex_u16(parts.next()?)?;
        let dev = BusSchemeServer::parse_hex_u16(parts.next()?)?;
        if parts.next().is_some() {
            return None;
        }
        Some((ven, dev))
    }

    fn render_inventory(&self) -> Vec<u8> {
        let mut out = alloc::vec::Vec::new();
        out.extend_from_slice(b"bus:dev.fn vendor:device class:sub prog_if rev irq\n");
        for d in &self.pci_cache {
            let line = format!(
                "{:02x}:{:02x}.{} {:04x}:{:04x} {:02x}:{:02x} {:02x} {:02x} {}\n",
                d.address.bus,
                d.address.device,
                d.address.function,
                d.vendor_id,
                d.device_id,
                d.class_code,
                d.subclass,
                d.prog_if,
                d.revision,
                d.interrupt_line
            );
            out.extend_from_slice(line.as_bytes());
        }
        out
    }
}

// ===========================================================================
// Tests : pure path/parsing helpers pinned by the security review.
// Host-runnable: cargo test -p strat9-bus-drivers
// ===========================================================================

#[cfg(test)]
mod review_tests {
    use super::*;

    // S5 : normalize_path: dot segments, `..` traversal, repeated slashes.

    #[test]
    fn s5_normalize_collapses_dots_and_slashes() {
        assert_eq!(
            BusSchemeServer::normalize_path("pci//find"),
            Some(String::from("pci/find"))
        );
        assert_eq!(
            BusSchemeServer::normalize_path("./status"),
            Some(String::from("status"))
        );
        assert_eq!(BusSchemeServer::normalize_path("/"), Some(String::new()));
        assert_eq!(BusSchemeServer::normalize_path(""), Some(String::new()));
    }

    #[test]
    fn s5_normalize_resolves_parent_segments_lexically() {
        // Before the fix, `..` passed through untouched and could bypass
        // prefix matching.
        assert_eq!(
            BusSchemeServer::normalize_path("pci/../nvme0/status"),
            Some(String::from("nvme0/status"))
        );
        assert_eq!(
            BusSchemeServer::normalize_path("a/b/../c"),
            Some(String::from("a/c"))
        );
    }

    #[test]
    fn s5_normalize_rejects_root_escaping_traversal() {
        assert_eq!(BusSchemeServer::normalize_path("../etc/passwd"), None);
        assert_eq!(BusSchemeServer::normalize_path("pci/../../x"), None);
    }

    // A4 : hardened hex parsing.

    #[test]
    fn a4_hex_parsers_reject_sign_and_repeated_prefixes() {
        assert!(BusSchemeServer::parse_hex_usize("0x10").is_some());
        assert_eq!(BusSchemeServer::parse_hex_usize("10"), Some(16));
        // Previously accepted (trim_start_matches looped):
        assert!(BusSchemeServer::parse_hex_usize("0x0x10").is_none());
        // Previously accepted (from_str_radix allows '+'):
        assert!(BusSchemeServer::parse_hex_usize("+1f").is_none());
        assert!(BusSchemeServer::parse_hex_usize("-1f").is_none());
        assert!(BusSchemeServer::parse_hex_usize("").is_none());
        assert!(BusSchemeServer::parse_hex_u8("100").is_none()); // > u8::MAX
        assert!(BusSchemeServer::parse_hex_u16("10000").is_none()); // > u16::MAX
    }

    #[test]
    fn a4_reg_offset_requires_valid_hex() {
        assert_eq!(BusSchemeServer::parse_reg_offset("reg/0x1c"), Some(28));
        assert!(BusSchemeServer::parse_reg_offset("reg/").is_none());
        assert!(BusSchemeServer::parse_reg_offset("reg/+4").is_none());
    }

    // V3 : strict pci sub-path validation.

    #[test]
    fn v3_pci_cfg_path_rejects_bad_width_and_bdf() {
        let (addr, off, w) = BusSchemeServer::parse_cfg_path("pci/cfg/00:1f.2/10/4").unwrap();
        assert_eq!((addr.device, addr.function), (31, 2));
        assert_eq!((off, w), (16, 4));
        // width must be 1, 2 or 4:
        assert!(BusSchemeServer::parse_cfg_path("pci/cfg/00:1f.2/10/3").is_none());
        // device > 31 / function > 7 are invalid BDFs:
        assert!(BusSchemeServer::parse_cfg_path("pci/cfg/00:20.0/10/4").is_none());
        assert!(BusSchemeServer::parse_cfg_path("pci/cfg/00:01.8/10/4").is_none());
        // extra segments rejected:
        assert!(BusSchemeServer::parse_cfg_path("pci/cfg/00:1f.2/10/4/x").is_none());
    }

    #[test]
    fn v3_pci_find_path_is_strictly_two_fields() {
        assert_eq!(BusSchemeServer::parse_find_path("pci/find/8086:100e"), None); // ':' not a separator
        assert_eq!(
            BusSchemeServer::parse_find_path("pci/find/8086/100e"),
            Some((0x8086, 0x100e))
        );
        assert!(BusSchemeServer::parse_find_path("pci/find/8086").is_none());
        assert!(BusSchemeServer::parse_find_path("pci/find/8086/100e/x").is_none());
    }

    #[test]
    fn v3_pci_bdf_bounds_device_and_function() {
        assert!(BusSchemeServer::parse_pci_bdf("ff:1f.7").is_some());
        assert!(BusSchemeServer::parse_pci_bdf("00:20.0").is_none()); // device 32
        assert!(BusSchemeServer::parse_pci_bdf("00:00.8").is_none()); // function 8
    }

    #[test]
    fn v3_firewall_id_parser_is_strict_hex() {
        assert_eq!(
            BusSchemeServer::parse_firewall_id("firewall/grant/0x3"),
            Some(3)
        );
        assert_eq!(
            BusSchemeServer::parse_firewall_id("firewall/release/10"),
            Some(16)
        );
        assert!(BusSchemeServer::parse_firewall_id("firewall/grant/+3").is_none());
        assert!(BusSchemeServer::parse_firewall_id("firewall/grant/0x0x3").is_none());
        assert!(BusSchemeServer::parse_firewall_id("firewall/grant/").is_none());
    }

    #[test]
    fn v3_pci_cfg_width_rejects_non_canonical_decimal() {
        assert!(BusSchemeServer::parse_cfg_path("pci/cfg/00:1f.2/10/+4").is_none());
        assert!(BusSchemeServer::parse_cfg_path("pci/cfg/00:1f.2/10/04").is_none());
        assert!(BusSchemeServer::parse_cfg_path("pci/cfg/00:1f.2/10/4").is_some());
    }
}
