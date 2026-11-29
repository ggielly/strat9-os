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

//! L2: AMD nested page table entry format (real kernel code, host memory).

extern crate alloc;

use std::collections::HashMap;

#[path = "../../kernel/src/s9vm/mmu.rs"]
mod mmu;

use mmu::{entry, Format, MmuError, Perms, SecondLevel, TableMemory, PAGE_SIZE};

struct HostTables {
    tables: HashMap<u64, [u64; 512]>,
    next: u64,
}

impl HostTables {
    fn new() -> Self {
        Self {
            tables: HashMap::new(),
            next: 0x1000,
        }
    }
}

impl TableMemory for HostTables {
    fn alloc_table(&mut self) -> Option<u64> {
        let id = self.next;
        self.next += PAGE_SIZE;
        self.tables.insert(id, [0u64; 512]);
        Some(id)
    }

    fn free_table(&mut self, table: u64) {
        self.tables.remove(&table);
    }

    fn read_entry(&self, table: u64, index: usize) -> u64 {
        self.tables.get(&table).map(|e| e[index]).unwrap_or(0)
    }

    fn write_entry(&mut self, table: u64, index: usize, value: u64) {
        self.tables.entry(table).or_insert([0u64; 512])[index] = value;
    }
}

const P: u64 = 1;
const W: u64 = 1 << 1;
const U: u64 = 1 << 2;
const NX: u64 = 1 << 63;

fn leaf(memory: &HostTables, root: u64, gpa: u64) -> u64 {
    let pml4 = memory.read_entry(root, ((gpa >> 39) & 0x1FF) as usize);
    let pdpt = memory.read_entry(pml4 & entry::ADDR_MASK, ((gpa >> 30) & 0x1FF) as usize);
    let pd = memory.read_entry(pdpt & entry::ADDR_MASK, ((gpa >> 21) & 0x1FF) as usize);
    memory.read_entry(pd & entry::ADDR_MASK, ((gpa >> 12) & 0x1FF) as usize)
}

fn pd_entry(memory: &HostTables, root: u64, gpa: u64) -> u64 {
    let pml4 = memory.read_entry(root, ((gpa >> 39) & 0x1FF) as usize);
    let pdpt = memory.read_entry(pml4 & entry::ADDR_MASK, ((gpa >> 30) & 0x1FF) as usize);
    memory.read_entry(pdpt & entry::ADDR_MASK, ((gpa >> 21) & 0x1FF) as usize)
}

#[test]
fn root_reports_its_format() {
    let mut memory = HostTables::new();
    assert_eq!(SecondLevel::new(&mut memory).unwrap().format(), Format::Ept);
    assert_eq!(SecondLevel::new_npt(&mut memory).unwrap().format(), Format::Npt);
}

#[test]
fn leaf_encodes_user_write_and_nx() {
    let mut memory = HostTables::new();
    let npt = SecondLevel::new_npt(&mut memory).unwrap();
    npt.map_4k(&mut memory, 0x1000, 0xA000, PAGE_SIZE, Perms::read_write()).unwrap();
    npt.map_4k(&mut memory, 0x2000, 0xB000, PAGE_SIZE, Perms::read_execute()).unwrap();
    npt.map_4k(&mut memory, 0x3000, 0xC000, PAGE_SIZE, Perms::read_write_execute()).unwrap();

    assert_eq!(leaf(&memory, npt.root_phys(), 0x1000), 0xA000 | P | W | U | NX, "rw-: NX set");
    assert_eq!(leaf(&memory, npt.root_phys(), 0x2000), 0xB000 | P | U, "r-x: read-only, executable");
    let rwx = leaf(&memory, npt.root_phys(), 0x3000);
    assert_eq!(rwx, 0xC000 | P | W | U);
    assert_eq!(rwx & (0x7 << 3), 0, "no EPT memory-type bits in an NPT entry");
}

#[test]
fn intermediate_entries_are_user_writable_and_executable() {
    let mut memory = HostTables::new();
    let npt = SecondLevel::new_npt(&mut memory).unwrap();
    npt.map_4k(&mut memory, 0x5000, 0x9000, PAGE_SIZE, Perms::read_execute()).unwrap();
    let pml4e = memory.read_entry(npt.root_phys(), 0);
    let pdpte = memory.read_entry(pml4e & entry::ADDR_MASK, 0);
    let pde = memory.read_entry(pdpte & entry::ADDR_MASK, 0);
    for e in [pml4e, pdpte, pde] {
        assert_eq!(e & 0x7, P | W | U);
        assert_eq!(e & NX, 0, "NX at an upper level would forbid every leaf below");
    }
}

#[test]
fn large_page_sets_ps_bit() {
    let mut memory = HostTables::new();
    let npt = SecondLevel::new_npt(&mut memory).unwrap();
    npt.map_2m(&mut memory, 0x20_0000, 0x40_0000, 0x20_0000, Perms::read_write_execute()).unwrap();
    assert_eq!(
        pd_entry(&memory, npt.root_phys(), 0x20_0000),
        0x40_0000 | P | W | U | entry::LARGE_PAGE
    );
    assert_eq!(npt.translate(&memory, 0x20_1234), Some(0x40_1234));
}

#[test]
fn non_readable_mappings_are_rejected_without_side_effects() {
    let mut memory = HostTables::new();
    let npt = SecondLevel::new_npt(&mut memory).unwrap();
    let write_only = Perms { read: false, write: true, execute: false };
    assert_eq!(
        npt.map_4k(&mut memory, 0x1000, 0x2000, PAGE_SIZE, write_only),
        Err(MmuError::UnsupportedPerms)
    );
    assert_eq!(npt.translate(&memory, 0x1000), None);
    assert_eq!(
        npt.map_2m(&mut memory, 0x20_0000, 0x40_0000, 0x20_0000, write_only),
        Err(MmuError::UnsupportedPerms)
    );
    assert_eq!(npt.translate(&memory, 0x20_0000), None);
}

#[test]
fn translate_and_unmap_work_like_ept() {
    let mut memory = HostTables::new();
    let npt = SecondLevel::new_npt(&mut memory).unwrap();
    npt.map_4k(&mut memory, 0x7000, 0x1_2000, PAGE_SIZE, Perms::read_write()).unwrap();
    assert_eq!(npt.translate(&memory, 0x7abc), Some(0x1_2abc));
    assert!(npt.unmap_4k(&mut memory, 0x7000));
    assert_eq!(npt.translate(&memory, 0x7abc), None);
}

#[test]
fn ept_encoding_is_unchanged() {
    let mut memory = HostTables::new();
    let ept = SecondLevel::new(&mut memory).unwrap();
    ept.map_4k(&mut memory, 0x1000, 0xA000, PAGE_SIZE, Perms::read_write()).unwrap();
    assert_eq!(
        leaf(&memory, ept.root_phys(), 0x1000),
        0xA000 | 0b011 | entry::MEMTYPE_WB
    );
}
