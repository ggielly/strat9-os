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
//! L2: Flattened Device Tree parser (issue #77).
//!
//! The parser is the verbatim kernel module; the fixtures are minimal DTBs
//! built in memory with the same token/offset encoding as real firmware blobs.
use kernel_l2_tests::dtb::{Fdt, FdtError};

const FDT_BEGIN_NODE: u32 = 1;
const FDT_END_NODE: u32 = 2;
const FDT_PROP: u32 = 3;
const FDT_END: u32 = 9;

fn push_be32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn push_padded(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(bytes);
    while out.len() % 4 != 0 {
        out.push(0);
    }
}

struct DtbBuilder {
    structure: Vec<u8>,
    strings: Vec<u8>,
}

impl DtbBuilder {
    fn new() -> Self {
        Self {
            structure: Vec::new(),
            strings: Vec::new(),
        }
    }

    fn string_offset(&mut self, name: &str) -> u32 {
        let offset = self.strings.len() as u32;
        self.strings.extend_from_slice(name.as_bytes());
        self.strings.push(0);
        offset
    }

    fn begin_node(&mut self, name: &str) {
        push_be32(&mut self.structure, FDT_BEGIN_NODE);
        let mut bytes = name.as_bytes().to_vec();
        bytes.push(0);
        push_padded(&mut self.structure, &bytes);
    }

    fn end_node(&mut self) {
        push_be32(&mut self.structure, FDT_END_NODE);
    }

    fn prop(&mut self, name: &str, value: &[u8]) {
        let nameoff = self.string_offset(name);
        push_be32(&mut self.structure, FDT_PROP);
        push_be32(&mut self.structure, value.len() as u32);
        push_be32(&mut self.structure, nameoff);
        push_padded(&mut self.structure, value);
    }

    fn prop_cells(&mut self, name: &str, cells: &[u32]) {
        let mut value = Vec::new();
        for cell in cells {
            push_be32(&mut value, *cell);
        }
        self.prop(name, &value);
    }

    fn finish(self) -> Vec<u8> {
        let mut structure = self.structure;
        push_be32(&mut structure, FDT_END);
        while structure.len() % 4 != 0 {
            structure.push(0);
        }
        let off_struct = 40usize;
        let off_strings = off_struct + structure.len();
        let totalsize = off_strings + self.strings.len();
        let mut header = Vec::with_capacity(off_struct);
        push_be32(&mut header, 0xd00d_feed);
        push_be32(&mut header, totalsize as u32);
        push_be32(&mut header, off_struct as u32);
        push_be32(&mut header, off_strings as u32);
        push_be32(&mut header, 0); // off_mem_rsvmap (unused by the parser)
        push_be32(&mut header, 17);
        push_be32(&mut header, 16);
        push_be32(&mut header, 0);
        push_be32(&mut header, self.strings.len() as u32);
        push_be32(&mut header, structure.len() as u32);
        header.extend_from_slice(&structure);
        header.extend_from_slice(&self.strings);
        header
    }
}

fn sample_dtb() -> Vec<u8> {
    let mut dtb = DtbBuilder::new();
    dtb.begin_node("");
    dtb.prop_cells("#address-cells", &[2]);
    dtb.prop_cells("#size-cells", &[2]);
    dtb.prop("compatible", b"linux,dummy-virt\0");

    dtb.begin_node("chosen");
    dtb.prop("bootargs", b"console=ttyAMA0 earlycon\0");
    dtb.prop("stdout-path", b"/soc/serial@9000000\0");
    dtb.end_node();

    dtb.begin_node("memory@40000000");
    dtb.prop("device_type", b"memory\0");
    dtb.prop_cells("reg", &[0, 0x4000_0000, 0, 0x8000_0000]);
    dtb.end_node();

    dtb.begin_node("soc");
    dtb.prop_cells("#address-cells", &[1]);
    dtb.prop_cells("#size-cells", &[1]);
    dtb.prop("compatible", b"simple-bus\0");
    dtb.prop("ranges", &[]);

    dtb.begin_node("serial@9000000");
    dtb.prop("compatible", b"arm,pl011\0arm,primecell\0");
    dtb.prop_cells("reg", &[0x0900_0000, 0x1000]);
    dtb.prop_cells("interrupts", &[0, 13]);
    dtb.end_node();

    dtb.end_node(); // soc

    dtb.begin_node("disabled@a000000");
    dtb.prop("compatible", b"vendor,disabled\0");
    dtb.prop("status", b"disabled\0");
    dtb.prop_cells("reg", &[0, 0x0a00_0000, 0, 0x1000]);
    dtb.end_node();

    dtb.begin_node("no-reg@b000000");
    dtb.prop("compatible", b"vendor,no-reg\0");
    dtb.end_node();

    dtb.end_node(); // root
    dtb.finish()
}

#[test]
fn finds_nodes_properties_and_cells() {
    let blob = sample_dtb();
    let fdt = Fdt::parse(&blob).expect("valid dtb");
    let root = fdt.root().unwrap();
    assert_eq!(
        root.compatible().unwrap().collect::<Vec<_>>(),
        ["linux,dummy-virt"]
    );

    let serial = fdt
        .find_node("/soc/serial@9000000")
        .unwrap()
        .expect("serial node");
    assert_eq!(serial.name(), "serial@9000000");
    assert_eq!(
        serial.compatible().unwrap().collect::<Vec<_>>(),
        ["arm,pl011", "arm,primecell"]
    );
    // Parent `soc` declares 1 address cell / 1 size cell.
    assert_eq!(serial.reg(1, 1).unwrap(), [(0x0900_0000, 0x1000)]);

    assert_eq!(fdt.bootargs().unwrap(), Some("console=ttyAMA0 earlycon"));
    assert_eq!(fdt.stdout_path().unwrap(), Some("/soc/serial@9000000"));
    assert_eq!(fdt.memory_regions().unwrap(), [(0x4000_0000, 0x8000_0000)]);
    assert!(fdt.find_node("/does/not/exist").unwrap().is_none());
    assert_eq!(fdt.get_property("/chosen", "missing").unwrap(), None);
}

#[test]
fn enumerates_only_enabled_devices_with_reg() {
    let blob = sample_dtb();
    let fdt = Fdt::parse(&blob).unwrap();
    let devices = fdt.platform_devices().unwrap();
    let names: Vec<&str> = devices.iter().map(|d| d.name.as_str()).collect();
    assert_eq!(names, ["serial@9000000"]);
    assert!(!names.contains(&"disabled@a000000"));
    assert!(!names.contains(&"no-reg@b000000"));

    let serial = devices.iter().find(|d| d.name == "serial@9000000").unwrap();
    assert_eq!(serial.reg, [(0x0900_0000, 0x1000)]);
    assert_eq!(serial.interrupts, Some(13));
    assert_eq!(serial.compatible, ["arm,pl011", "arm,primecell"]);
}

#[test]
fn rejects_malformed_blobs() {
    let blob = sample_dtb();
    assert_eq!(Fdt::parse(&[]).unwrap_err(), FdtError::Truncated);
    assert_eq!(Fdt::parse(&blob[..20]).unwrap_err(), FdtError::Truncated);

    let mut bad_magic = blob.clone();
    bad_magic[3] ^= 0xff;
    assert_eq!(Fdt::parse(&bad_magic).unwrap_err(), FdtError::BadMagic);

    let mut old_version = blob.clone();
    old_version[20..24].copy_from_slice(&15u32.to_be_bytes());
    assert_eq!(
        Fdt::parse(&old_version).unwrap_err(),
        FdtError::UnsupportedVersion
    );

    let mut oversized = blob.clone();
    oversized[4..8].copy_from_slice(&(blob.len() as u32 + 1).to_be_bytes());
    assert_eq!(Fdt::parse(&oversized).unwrap_err(), FdtError::Truncated);

    // Corrupt a structure token: parser must report an error, not panic.
    let mut bad_token = blob;
    bad_token[40..44].copy_from_slice(&0xdead_beefu32.to_be_bytes());
    assert_eq!(
        Fdt::parse(&bad_token).unwrap().root().unwrap_err(),
        FdtError::Malformed
    );
}
