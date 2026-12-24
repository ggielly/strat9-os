//! Host regression cases for the FAT32 boot-module parser.
//!
//! The kernel module is included verbatim. `heapless` is replaced by a small
//! std-backed shim with the same fixed-capacity push contract so the parser
//! can be exercised on the host without adding a new dependency to the crate.
#![allow(dead_code)]
extern crate alloc;
extern crate self as heapless;

use std::vec::Vec as StdVec;

#[macro_export]
macro_rules! serial_println {
    ($($arg:tt)*) => {{
        if false {
            let _ = format_args!($($arg)*);
        }
    }};
}

#[derive(Debug, Clone, Default)]
pub struct String<const N: usize>(std::string::String);

impl<const N: usize> String<N> {
    pub fn new() -> Self {
        Self(std::string::String::new())
    }
    pub fn push(&mut self, value: char) -> Result<(), ()> {
        if self.0.len() + value.len_utf8() > N {
            return Err(());
        }
        self.0.push(value);
        Ok(())
    }
    pub fn push_str(&mut self, value: &str) -> Result<(), ()> {
        if self.0.len() + value.len() > N {
            return Err(());
        }
        self.0.push_str(value);
        Ok(())
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl<const N: usize> core::ops::Deref for String<N> {
    type Target = str;
    fn deref(&self) -> &str {
        &self.0
    }
}

impl<const N: usize> core::fmt::Display for String<N> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Clone)]
pub struct Vec<T, const N: usize>(std::vec::Vec<T>);

impl<T, const N: usize> Vec<T, N> {
    pub fn new() -> Self {
        Self(std::vec::Vec::new())
    }
    pub fn push(&mut self, value: T) -> Result<(), ()> {
        if self.0.len() >= N {
            return Err(());
        }
        self.0.push(value);
        Ok(())
    }
    pub fn iter(&self) -> std::slice::Iter<'_, T> {
        self.0.iter()
    }
    pub fn len(&self) -> usize {
        self.0.len()
    }
}

pub mod block_device {
    pub trait BlockDevice {
        fn read_block(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), ()>;
        fn block_size(&self) -> u64;
    }
}

#[path = "../../kernel/src/boot/fat32_loader.rs"]
mod fat32_loader;

use block_device::BlockDevice;

struct Device {
    image: StdVec<u8>,
    block_size: usize,
}

impl Device {
    fn new(image: StdVec<u8>, block_size: usize) -> Self {
        Self { image, block_size }
    }
}

impl BlockDevice for Device {
    fn read_block(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), ()> {
        if buf.len() != self.block_size {
            return Err(());
        }
        let offset = usize::try_from(lba)
            .ok()
            .and_then(|lba| lba.checked_mul(self.block_size))
            .ok_or(())?;
        let end = offset.checked_add(buf.len()).ok_or(())?;
        let source = self.image.get(offset..end).ok_or(())?;
        buf.copy_from_slice(source);
        Ok(())
    }

    fn block_size(&self) -> u64 {
        self.block_size as u64
    }
}

const SECTOR: usize = 512;
const TOTAL_SECTORS: usize = 64;
const FAT_LBA: usize = 1;
const ROOT_CLUSTER: usize = 2;
const MODULES_CLUSTER: usize = 5;
const CONSOLE_CLUSTER: usize = 3;
const INIT_CLUSTER: usize = 4;

fn elf_bytes(marker: u8) -> StdVec<u8> {
    let mut bytes = std::vec![0u8; 64];
    bytes[..4].copy_from_slice(b"\x7fELF");
    bytes[4] = 2; // ELFCLASS64
    bytes[5] = 1; // little endian
    bytes[6] = 1;
    bytes[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    bytes[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    bytes[63] = marker;
    bytes
}

fn put_short(
    dir: &mut [u8],
    slot: usize,
    name: &[u8; 11],
    attr: u8,
    cluster: u32,
    size: u32,
) {
    let raw = &mut dir[slot * 32..slot * 32 + 32];
    raw[..11].copy_from_slice(name);
    raw[11] = attr;
    raw[20..22].copy_from_slice(&((cluster >> 16) as u16).to_le_bytes());
    raw[26..28].copy_from_slice(&(cluster as u16).to_le_bytes());
    raw[28..32].copy_from_slice(&size.to_le_bytes());
}

fn put_lfn_chain(
    dir: &mut [u8],
    slot: &mut usize,
    name: &str,
    checksum: u8,
) {
    let units: StdVec<u16> = name.encode_utf16().collect();
    let count = units.len().div_ceil(13);
    assert!(count <= 20);
    let positions = [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];
    for ordinal in (1..=count).rev() {
        let raw = &mut dir[*slot * 32..*slot * 32 + 32];
        raw.fill(0);
        raw[0] = ordinal as u8 | if ordinal == count { 0x40 } else { 0 };
        raw[11] = 0x0F;
        raw[13] = checksum;
        let base = (ordinal - 1) * 13;
        for (position_index, &pos) in positions.iter().enumerate() {
            let unit = if base + position_index < units.len() {
                units[base + position_index]
            } else if base + position_index == units.len() {
                0
            } else {
                0xFFFF
            };
            raw[pos..pos + 2].copy_from_slice(&unit.to_le_bytes());
        }
        *slot += 1;
    }
}

fn image() -> StdVec<u8> {
    let mut image = std::vec![0u8; TOTAL_SECTORS * SECTOR];
    // BPB
    image[0x0B..0x0D].copy_from_slice(&(SECTOR as u16).to_le_bytes());
    image[0x0D] = 1; // sectors per cluster
    image[0x0E..0x10].copy_from_slice(&1u16.to_le_bytes()); // reserved
    image[0x10] = 1; // FAT count
    image[0x20..0x24].copy_from_slice(&(TOTAL_SECTORS as u32).to_le_bytes());
    image[0x24..0x28].copy_from_slice(&1u32.to_le_bytes()); // sectors/FAT
    image[0x2C..0x30].copy_from_slice(&(ROOT_CLUSTER as u32).to_le_bytes());
    image[0x52..0x58].copy_from_slice(b"FAT32 ");
    image[0x1FE] = 0x55;
    image[0x1FF] = 0xAA;

    // FAT entries: root, files and module directory are all one-cluster chains.
    for cluster in [ROOT_CLUSTER, MODULES_CLUSTER, CONSOLE_CLUSTER, INIT_CLUSTER] {
        let offset = FAT_LBA * SECTOR + cluster * 4;
        image[offset..offset + 4].copy_from_slice(&0x0FFF_FFFFu32.to_le_bytes());
    }

    let root = &mut image[ROOT_CLUSTER * SECTOR..ROOT_CLUSTER * SECTOR + SECTOR];
    put_short(root, 0, b"MODULES    ", 0x10, MODULES_CLUSTER as u32, 0);

    let modules = &mut image[MODULES_CLUSTER * SECTOR..MODULES_CLUSTER * SECTOR + SECTOR];
    let mut slot = 0usize;
    // console_admin.elf needs two LFN entries.
    put_lfn_chain(modules, &mut slot, "console_admin.elf", 0x42);
    put_short(modules, slot, b"CONSOL~1ELF", 0x20, CONSOLE_CLUSTER as u32, 64);
    slot += 1;
    put_short(modules, slot, b"INIT    ELF", 0x20, INIT_CLUSTER as u32, 64);

    image[CONSOLE_CLUSTER * SECTOR..CONSOLE_CLUSTER * SECTOR + 64]
        .copy_from_slice(&elf_bytes(0xAA));
    image[INIT_CLUSTER * SECTOR..INIT_CLUSTER * SECTOR + 64].copy_from_slice(&elf_bytes(0xBB));
    image
}

#[test]
fn long_names_resolve_in_correct_character_order() {
    let mut device = Device::new(image(), SECTOR);
    let mut fs = fat32_loader::FatFs::new(&mut device).expect("valid FAT32 image");
    let file = fs
        .read_file("/modules/console_admin.elf")
        .expect("long module path resolves");
    assert_eq!(file, elf_bytes(0xAA));
    assert_eq!(
        fs.read_file("/modules/init.elf").expect("short path"),
        elf_bytes(0xBB)
    );
}

#[test]
fn four_kib_sectors_map_fat_sector_offsets() {
    let mut device = Device::new(image(), 4096);
    let mut fs = fat32_loader::FatFs::new(&mut device).expect("4 KiB device mount");
    let file = fs
        .read_file("/modules/console_admin.elf")
        .expect("4 KiB block reads the right FAT and data sectors");
    assert_eq!(file, elf_bytes(0xAA));
}

#[test]
fn malformed_bpb_arithmetic_is_rejected_without_panicking() {
    let mut bytes = image();
    bytes[0x24..0x28].copy_from_slice(&u32::MAX.to_le_bytes());
    bytes[0x10] = 255;
    let mut device = Device::new(bytes, SECTOR);
    assert!(fat32_loader::FatFs::new(&mut device).is_none());
}

#[test]
fn short_elf_header_is_rejected_without_out_of_bounds_panic() {
    let mut bytes = image();
    let entry = MODULES_CLUSTER * SECTOR + 2 * 32; // first short entry after 2 LFN slots
    bytes[entry + 28..entry + 32].copy_from_slice(&17u32.to_le_bytes());
    let mut device = Device::new(bytes, SECTOR);
    assert!(fat32_loader::load_module(&mut device, "/modules/console_admin.elf").is_none());
}

#[test]
fn load_all_modules_recognises_long_module_names() {
    let mut device = Device::new(image(), SECTOR);
    let modules = fat32_loader::load_all_modules(&mut device);
    assert_eq!(modules.console_admin.map(|module| module.size), Some(64));
    assert_eq!(modules.init.map(|module| module.size), Some(64));
}
