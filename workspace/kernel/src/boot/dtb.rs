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
//! Safe Flattened Device Tree (FDT/DTB) parser and board discovery API (#77).
//!
//! Pure, bounds-checked parser over a `&[u8]` DTB image. It never uses
//! `unsafe`: every offset and length is validated before slicing, and a
//! malformed blob yields [`FdtError`] instead of panicking.
//!
//! Public surface:
//! - [`Fdt::parse`] validates the header and exposes [`Fdt::find_node`],
//!   [`Fdt::get_property`], [`Fdt::get_reg`], [`Fdt::bootargs`],
//!   [`Fdt::stdout_path`] and [`Fdt::platform_devices`].
//! - [`Node::compatible`] yields the NUL-separated `compatible` strings;
//!   [`Node::reg`] decodes `reg` entries with the parent's cell counts.
use alloc::{string::String, vec::Vec};

/// FDT header magic, big-endian (`0xd00dfeed`).
pub const FDT_MAGIC: u32 = 0xd00d_feed;
/// Size of the FDT header (struct fdt_header, version 16+).
const FDT_HEADER_SIZE: usize = 40;
const OFFSET_TOTALSIZE: usize = 4;
const OFFSET_OFF_DT_STRUCT: usize = 8;
const OFFSET_OFF_DT_STRINGS: usize = 12;
const OFFSET_SIZE_DT_STRINGS: usize = 32;
const OFFSET_SIZE_DT_STRUCT: usize = 36;

const FDT_BEGIN_NODE: u32 = 1;
const FDT_END_NODE: u32 = 2;
const FDT_PROP: u32 = 3;
const FDT_NOP: u32 = 4;
const FDT_END: u32 = 9;

/// Maximum node nesting depth supported by [`Fdt::platform_devices`].
const MAX_DEPTH: usize = 32;
/// Maximum number of `memory` regions reported by [`Fdt::memory_regions`].
pub const MAX_MEMORY_REGIONS: usize = 16;

/// Reason a DTB blob was rejected. All parsing is bounds-checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FdtError {
    /// Header shorter than 40 bytes or range beyond the blob.
    Truncated,
    /// First big-endian word is not [`FDT_MAGIC`].
    BadMagic,
    /// Version below 16 or malformed header sizes.
    UnsupportedVersion,
    /// Structure block token stream violated the format.
    Malformed,
}

fn be_u32(data: &[u8], off: usize) -> Result<u32, FdtError> {
    let end = off.checked_add(4).ok_or(FdtError::Truncated)?;
    let bytes = data.get(off..end).ok_or(FdtError::Truncated)?;
    Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

/// Parsed FDT header and slices into the original blob.
#[derive(Debug, Clone, Copy)]
pub struct Fdt<'a> {
    struct_block: &'a [u8],
    strings_block: &'a [u8],
}

/// One node discovered in the tree, with its properties and name.
#[derive(Debug, Clone, Copy)]
pub struct Node<'a> {
    name: &'a str,
    props: &'a [u8],
    strings: &'a [u8],
    depth: usize,
}

/// Property iterator entry.
#[derive(Debug, Clone, Copy)]
pub struct Property<'a> {
    pub name: &'a str,
    pub value: &'a [u8],
}

/// A discovered platform device (node with a usable `compatible`/`reg`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformDevice {
    pub name: String,
    pub compatible: Vec<String>,
    pub reg: Vec<(u64, u64)>,
    pub interrupts: Option<u32>,
}

impl<'a> Fdt<'a> {
    /// Validates the FDT header and computes the structure/strings slices.
    pub fn parse(data: &'a [u8]) -> Result<Self, FdtError> {
        if data.len() < FDT_HEADER_SIZE {
            return Err(FdtError::Truncated);
        }
        if be_u32(data, 0)? != FDT_MAGIC {
            return Err(FdtError::BadMagic);
        }
        let totalsize = be_u32(data, OFFSET_TOTALSIZE)? as usize;
        if totalsize < FDT_HEADER_SIZE || totalsize > data.len() {
            return Err(FdtError::Truncated);
        }
        let data = &data[..totalsize];
        let version = be_u32(data, 20)?;
        if version < 16 {
            return Err(FdtError::UnsupportedVersion);
        }
        let off_struct = be_u32(data, OFFSET_OFF_DT_STRUCT)? as usize;
        let off_strings = be_u32(data, OFFSET_OFF_DT_STRINGS)? as usize;
        let size_struct = be_u32(data, OFFSET_SIZE_DT_STRUCT)? as usize;
        let size_strings = be_u32(data, OFFSET_SIZE_DT_STRINGS)? as usize;
        let struct_end = off_struct
            .checked_add(size_struct)
            .ok_or(FdtError::Truncated)?;
        let strings_end = off_strings
            .checked_add(size_strings)
            .ok_or(FdtError::Truncated)?;
        let struct_block = data
            .get(off_struct..struct_end)
            .ok_or(FdtError::Truncated)?;
        let strings_block = data
            .get(off_strings..strings_end)
            .ok_or(FdtError::Truncated)?;
        // Structure and strings blocks must be 4-byte aligned relative to the header.
        if off_struct % 4 != 0 {
            return Err(FdtError::Malformed);
        }
        Ok(Self {
            struct_block,
            strings_block,
        })
    }

    /// Root node (`/`).
    pub fn root(&self) -> Result<Node<'a>, FdtError> {
        let (name, props, _) = self.parse_node_at(0, 0)?;
        Ok(Node {
            name,
            props,
            strings: self.strings_block,
            depth: 0,
        })
    }

    /// Finds a node by absolute path. Path components may include the unit
    /// address (e.g. `/soc/serial@10000000`); an empty path or `/` selects root.
    pub fn find_node(&self, path: &str) -> Result<Option<Node<'a>>, FdtError> {
        let target: Vec<&str> = path
            .split('/')
            .filter(|segment| !segment.is_empty())
            .collect();
        if target.is_empty() {
            return self.root().map(Some);
        }
        let mut pos = 0usize;
        let mut depth = 0usize;
        let mut matches = [false; MAX_DEPTH + 1];
        while pos + 4 <= self.struct_block.len() {
            let token = be_u32(self.struct_block, pos)?;
            pos += 4;
            match token {
                FDT_BEGIN_NODE => {
                    let (name, body_start) = self.read_node_name(pos)?;
                    let parent_matches = depth == 0 || matches[depth - 1];
                    matches[depth] = if depth == 0 {
                        true
                    } else {
                        parent_matches && target.get(depth - 1) == Some(&name)
                    };
                    if matches[depth] && target.len() == depth {
                        let props_end = self.props_region_end(body_start)?.0;
                        return Ok(Some(Node {
                            name,
                            props: &self.struct_block[body_start..props_end],
                            strings: self.strings_block,
                            depth,
                        }));
                    }
                    depth += 1;
                    if depth > MAX_DEPTH {
                        return Err(FdtError::Malformed);
                    }
                    pos = body_start;
                }
                FDT_END_NODE => {
                    if depth == 0 {
                        return Err(FdtError::Malformed);
                    }
                    depth -= 1;
                }
                FDT_PROP => {
                    let len = be_u32(self.struct_block, pos)? as usize;
                    pos = pos.checked_add(8).ok_or(FdtError::Malformed)?;
                    let end = pos.checked_add(len).ok_or(FdtError::Malformed)?;
                    let padded_end = end.checked_add(3).ok_or(FdtError::Malformed)? & !3;
                    if padded_end > self.struct_block.len() {
                        return Err(FdtError::Truncated);
                    }
                    pos = padded_end;
                }
                FDT_NOP => {}
                FDT_END => break,
                _ => return Err(FdtError::Malformed),
            }
        }
        Ok(None)
    }

    /// Reads a property of the node at `path`.
    pub fn get_property(&self, path: &str, prop: &str) -> Result<Option<&'a [u8]>, FdtError> {
        let Some(node) = self.find_node(path)? else {
            return Ok(None);
        };
        node.property(prop)
    }

    /// Decodes the `reg` property of `path` using its parent's cell counts
    /// (defaults 2/2 when the parent does not declare them).
    pub fn get_reg(&self, path: &str) -> Result<Option<Vec<(u64, u64)>>, FdtError> {
        let Some(node) = self.find_node(path)? else {
            return Ok(None);
        };
        let (addr_cells, size_cells) = match self.parent_cells(path)? {
            Some(cells) => cells,
            None => (2, 2),
        };
        node.reg(addr_cells, size_cells).map(Some)
    }

    /// Kernel boot command line from `/chosen/bootargs`.
    pub fn bootargs(&self) -> Result<Option<&'a str>, FdtError> {
        let Some(raw) = self.get_property("/chosen", "bootargs")? else {
            return Ok(None);
        };
        let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
        Ok(core::str::from_utf8(&raw[..end]).ok())
    }

    /// Console selection from `/chosen/stdout-path`.
    pub fn stdout_path(&self) -> Result<Option<&'a str>, FdtError> {
        let Some(raw) = self.get_property("/chosen", "stdout-path")? else {
            return Ok(None);
        };
        let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
        Ok(core::str::from_utf8(&raw[..end]).ok())
    }

    /// Memory regions from the root node's `memory` children (`reg` entries).
    pub fn memory_regions(&self) -> Result<Vec<(u64, u64)>, FdtError> {
        let mut out = Vec::new();
        let mut pieces = self.walk()?;
        let mut stack: [Option<WalkFrame<'a>>; MAX_DEPTH] = [None; MAX_DEPTH];
        let mut depth = 0usize;
        while let Some(step) = pieces.next_step()? {
            match step {
                WalkStep::Begin { name, body_start } => {
                    let props_end = self.props_region_end(body_start)?.0;
                    let props = &self.struct_block[body_start..props_end];
                    if depth >= MAX_DEPTH {
                        return Err(FdtError::Malformed);
                    }
                    stack[depth] = Some(WalkFrame { props });
                    // `memory` nodes live directly under root.
                    if depth == 1 && (name == "memory" || name.starts_with("memory@")) {
                        let node = Node {
                            name,
                            props,
                            strings: self.strings_block,
                            depth,
                        };
                        let (ac, sc) = self.cells_from_props(stack[0].unwrap().props);
                        for entry in node.reg(ac, sc)? {
                            if out.len() >= MAX_MEMORY_REGIONS {
                                return Ok(out);
                            }
                            out.push(entry);
                        }
                    }
                    depth += 1;
                }
                WalkStep::End => {
                    if depth == 0 {
                        return Err(FdtError::Malformed);
                    }
                    depth -= 1;
                }
            }
        }
        Ok(out)
    }

    /// Enumerates platform devices: nodes with a `compatible` property, not
    /// `status = "disabled"`, that decode at least one `reg` entry.
    pub fn platform_devices(&self) -> Result<Vec<PlatformDevice>, FdtError> {
        let mut out = Vec::new();
        let mut pieces = self.walk()?;
        let mut stack: [Option<WalkFrame<'a>>; MAX_DEPTH] = [None; MAX_DEPTH];
        let mut depth = 0usize;
        while let Some(step) = pieces.next_step()? {
            match step {
                WalkStep::Begin { name, body_start } => {
                    let props_end = self.props_region_end(body_start)?.0;
                    let props = &self.struct_block[body_start..props_end];
                    if depth >= MAX_DEPTH {
                        return Err(FdtError::Malformed);
                    }
                    stack[depth] = Some(WalkFrame { props });
                    let node = Node {
                        name,
                        props,
                        strings: self.strings_block,
                        depth,
                    };
                    if let Some(status) = node.property("status")? {
                        let status = c_str_bytes(status);
                        if status == b"disabled" || status == b"fail" {
                            depth += 1;
                            continue;
                        }
                    }
                    let compatible: Vec<String> =
                        node.compatible()?.map(|s| String::from(s)).collect();
                    if !compatible.is_empty() {
                        let (ac, sc) = if depth > 0 {
                            self.cells_from_props(stack[depth - 1].unwrap().props)
                        } else {
                            (2, 2)
                        };
                        let reg = node.reg(ac, sc)?;
                        if !reg.is_empty() {
                            let interrupts = node.interrupts()?;
                            out.push(PlatformDevice {
                                name: String::from(name),
                                compatible,
                                reg,
                                interrupts,
                            });
                        }
                    }
                    depth += 1;
                }
                WalkStep::End => {
                    if depth == 0 {
                        return Err(FdtError::Malformed);
                    }
                    depth -= 1;
                }
            }
        }
        Ok(out)
    }

    fn walk(&self) -> Result<Walk<'a>, FdtError> {
        Ok(Walk { fdt: *self, pos: 0 })
    }

    fn cells_from_props(&self, props: &'a [u8]) -> (u8, u8) {
        let addr = self
            .prop_in(props, "#address-cells")
            .ok()
            .flatten()
            .filter(|v| v.len() >= 4)
            .map(|v| u32::from_be_bytes([v[0], v[1], v[2], v[3]]) as u8)
            .unwrap_or(2);
        let size = self
            .prop_in(props, "#size-cells")
            .ok()
            .flatten()
            .filter(|v| v.len() >= 4)
            .map(|v| u32::from_be_bytes([v[0], v[1], v[2], v[3]]) as u8)
            .unwrap_or(2);
        (addr.min(2), size.min(2))
    }

    fn parent_cells(&self, path: &str) -> Result<Option<(u8, u8)>, FdtError> {
        let trimmed = path.trim_end_matches('/');
        let Some((parent, _)) = trimmed.rsplit_once('/') else {
            return Ok(None);
        };
        let parent = if parent.is_empty() { "/" } else { parent };
        let Some(node) = self.find_node(parent)? else {
            return Ok(None);
        };
        Ok(Some(self.cells_from_props(node.props)))
    }

    fn prop_in(&self, props: &'a [u8], wanted: &str) -> Result<Option<&'a [u8]>, FdtError> {
        let mut pos = 0usize;
        while pos + 4 <= props.len() {
            let token = be_u32(props, pos)?;
            pos += 4;
            match token {
                FDT_PROP => {
                    let len = be_u32(props, pos)? as usize;
                    let nameoff = be_u32(props, pos + 4)? as usize;
                    pos += 8;
                    let value = props.get(pos..pos + len).ok_or(FdtError::Truncated)?;
                    let padded = (len + 3) & !3;
                    pos += padded;
                    if pos > props.len() {
                        return Err(FdtError::Truncated);
                    }
                    let name = c_str_str(self.c_str_at(nameoff)?);
                    if name == wanted {
                        return Ok(Some(value));
                    }
                }
                FDT_NOP => {}
                _ => break,
            }
        }
        Ok(None)
    }

    fn parse_node_at(
        &self,
        pos: usize,
        _depth: usize,
    ) -> Result<(&'a str, &'a [u8], usize), FdtError> {
        if be_u32(self.struct_block, pos)? != FDT_BEGIN_NODE {
            return Err(FdtError::Malformed);
        }
        let (name, body_start) = self.read_node_name(pos + 4)?;
        let (props_end, _) = self.props_region_end(body_start)?;
        Ok((name, &self.struct_block[body_start..props_end], body_start))
    }

    /// Returns `(pos_after_props, first_child_token)` for the node whose body
    /// starts at `pos`.
    fn props_region_end(&self, mut pos: usize) -> Result<(usize, u32), FdtError> {
        loop {
            if pos + 4 > self.struct_block.len() {
                return Err(FdtError::Truncated);
            }
            let token = be_u32(self.struct_block, pos)?;
            match token {
                FDT_PROP => {
                    let len = be_u32(self.struct_block, pos + 4)? as usize;
                    pos = pos.checked_add(12).ok_or(FdtError::Malformed)?;
                    let end = pos.checked_add(len).ok_or(FdtError::Malformed)?;
                    let padded_end = end.checked_add(3).ok_or(FdtError::Malformed)? & !3;
                    if padded_end > self.struct_block.len() {
                        return Err(FdtError::Truncated);
                    }
                    pos = padded_end;
                }
                FDT_NOP => pos += 4,
                other => return Ok((pos, other)),
            }
        }
    }

    fn read_node_name(&self, pos: usize) -> Result<(&'a str, usize), FdtError> {
        let rest = self.struct_block.get(pos..).ok_or(FdtError::Truncated)?;
        let end = rest
            .iter()
            .position(|&b| b == 0)
            .ok_or(FdtError::Malformed)?;
        let name = core::str::from_utf8(&rest[..end]).map_err(|_| FdtError::Malformed)?;
        let next = pos.checked_add(end + 1).ok_or(FdtError::Malformed)?;
        // Node name is NUL-terminated and padded to 4 bytes.
        let aligned = next.checked_add(3).ok_or(FdtError::Malformed)? & !3;
        if aligned > self.struct_block.len() {
            return Err(FdtError::Truncated);
        }
        Ok((name, aligned))
    }

    fn c_str_at(&self, off: usize) -> Result<&'a [u8], FdtError> {
        let rest = self.strings_block.get(off..).ok_or(FdtError::Truncated)?;
        let end = rest
            .iter()
            .position(|&b| b == 0)
            .ok_or(FdtError::Malformed)?;
        Ok(&rest[..end])
    }
}

fn c_str_bytes(raw: &[u8]) -> &[u8] {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    &raw[..end]
}

fn c_str_str(raw: &[u8]) -> &str {
    core::str::from_utf8(c_str_bytes(raw)).unwrap_or("")
}

impl<'a> Node<'a> {
    pub fn name(&self) -> &'a str {
        self.name
    }

    pub fn depth(&self) -> usize {
        self.depth
    }

    /// Returns the raw value bytes of a property, or `None` when absent.
    pub fn property(&self, wanted: &str) -> Result<Option<&'a [u8]>, FdtError> {
        let mut pos = 0usize;
        while pos + 12 <= self.props.len() {
            let token = be_u32(self.props, pos)?;
            if token == FDT_NOP {
                pos += 4;
                continue;
            }
            if token != FDT_PROP {
                break;
            }
            let len = be_u32(self.props, pos + 4)? as usize;
            let nameoff = be_u32(self.props, pos + 8)? as usize;
            pos += 12;
            let value = self.props.get(pos..pos + len).ok_or(FdtError::Truncated)?;
            let padded = (len + 3) & !3;
            pos += padded;
            if pos > self.props.len() {
                return Err(FdtError::Truncated);
            }
            let off = nameoff as usize;
            let rest = self.strings.get(off..).ok_or(FdtError::Truncated)?;
            let end = rest
                .iter()
                .position(|&b| b == 0)
                .ok_or(FdtError::Malformed)?;
            if &rest[..end] == wanted.as_bytes() {
                return Ok(Some(value));
            }
        }
        Ok(None)
    }

    /// Iterates over all properties of this node.
    pub fn properties(&self) -> Result<Vec<Property<'a>>, FdtError> {
        let mut out = Vec::new();
        let mut pos = 0usize;
        while pos + 12 <= self.props.len() {
            let token = be_u32(self.props, pos)?;
            if token == FDT_NOP {
                pos += 4;
                continue;
            }
            if token != FDT_PROP {
                break;
            }
            let len = be_u32(self.props, pos + 4)? as usize;
            let nameoff = be_u32(self.props, pos + 8)? as usize;
            pos += 12;
            let value = self.props.get(pos..pos + len).ok_or(FdtError::Truncated)?;
            let padded = (len + 3) & !3;
            pos += padded;
            let rest = self.strings.get(nameoff..).ok_or(FdtError::Truncated)?;
            let end = rest
                .iter()
                .position(|&b| b == 0)
                .ok_or(FdtError::Malformed)?;
            let name = core::str::from_utf8(&rest[..end]).map_err(|_| FdtError::Malformed)?;
            out.push(Property { name, value });
        }
        Ok(out)
    }

    /// NUL-separated strings of the `compatible` property.
    pub fn compatible(&self) -> Result<alloc::vec::IntoIter<&'a str>, FdtError> {
        let mut out = Vec::new();
        let Some(raw) = self.property("compatible")? else {
            return Ok(out.into_iter());
        };
        for part in raw.split(|&b| b == 0) {
            if part.is_empty() {
                continue;
            }
            out.push(core::str::from_utf8(part).map_err(|_| FdtError::Malformed)?);
        }
        Ok(out.into_iter())
    }

    /// Decodes `reg` entries with the supplied parent cell counts.
    pub fn reg(&self, addr_cells: u8, size_cells: u8) -> Result<Vec<(u64, u64)>, FdtError> {
        let Some(raw) = self.property("reg")? else {
            return Ok(Vec::new());
        };
        if addr_cells > 2 || size_cells > 2 {
            return Err(FdtError::Malformed);
        }
        let entry_len = (addr_cells as usize + size_cells as usize) * 4;
        if entry_len == 0 {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for chunk in raw.chunks_exact(entry_len) {
            let addr = read_cells(&chunk[..addr_cells as usize * 4]);
            let size = read_cells(&chunk[addr_cells as usize * 4..]);
            out.push((addr, size));
        }
        Ok(out)
    }

    fn interrupts(&self) -> Result<Option<u32>, FdtError> {
        let Some(value) = self.property("interrupts")? else {
            return Ok(None);
        };
        if value.len() < 4 {
            return Ok(None);
        }
        // GIC bindings encode <type number flags>: report the interrupt
        // number (second cell) when present, otherwise the single cell.
        let offset = if value.len() >= 8 { 4 } else { 0 };
        Ok(Some(u32::from_be_bytes([
            value[offset],
            value[offset + 1],
            value[offset + 2],
            value[offset + 3],
        ])))
    }
}

fn read_cells(bytes: &[u8]) -> u64 {
    let mut value = 0u64;
    for chunk in bytes.chunks_exact(4) {
        value = (value << 32) | u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]) as u64;
    }
    value
}

#[derive(Clone, Copy)]
struct WalkFrame<'a> {
    props: &'a [u8],
}

enum WalkStep<'a> {
    Begin { name: &'a str, body_start: usize },
    End,
}

struct Walk<'a> {
    fdt: Fdt<'a>,
    pos: usize,
}

impl<'a> Walk<'a> {
    fn next_step(&mut self) -> Result<Option<WalkStep<'a>>, FdtError> {
        loop {
            if self.pos + 4 > self.fdt.struct_block.len() {
                return Ok(None);
            }
            let token = be_u32(self.fdt.struct_block, self.pos)?;
            self.pos += 4;
            match token {
                FDT_BEGIN_NODE => {
                    let (name, body_start) = self.fdt.read_node_name(self.pos)?;
                    self.pos = body_start;
                    return Ok(Some(WalkStep::Begin { name, body_start }));
                }
                FDT_END_NODE => return Ok(Some(WalkStep::End)),
                FDT_PROP => {
                    let len = be_u32(self.fdt.struct_block, self.pos)? as usize;
                    self.pos = self.pos.checked_add(8).ok_or(FdtError::Malformed)?;
                    let end = self.pos.checked_add(len).ok_or(FdtError::Malformed)?;
                    let padded = end.checked_add(3).ok_or(FdtError::Malformed)? & !3;
                    if padded > self.fdt.struct_block.len() {
                        return Err(FdtError::Truncated);
                    }
                    self.pos = padded;
                }
                FDT_NOP => {}
                FDT_END => return Ok(None),
                _ => return Err(FdtError::Malformed),
            }
        }
    }
}
