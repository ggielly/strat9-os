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

//! Loadable kernel module support (P2.1).
//!
//! A module is a signed envelope containing an ELF64 `ET_REL` x86-64 image:
//!
//! ```text
//! offset  size  field
//! 0       4     magic "KMOD"
//! 4       4     version (1)
//! 8       8     Ed25519 key id
//! 16      64    Ed25519 signature over the payload
//! 80      4     payload length (ELF)
//! 84      ...   payload (ELF64 ET_REL)
//! ```
//!
//! The loader maps allocatable sections into a dedicated module arena with
//! W^X: writable sections are RW+NX, code is RX, rodata is R+NX. It applies
//! RELA relocations against kernel exports (and module exports), records the
//! module in `hardware::module`, and queues the `init`/`module_init` symbol for
//! execution once the scheduler/VFS are available.
//!
//! Signature verification fails closed: `crypto::verify_signature` must return
//! `VerifyResult::Valid`.

use crate::hardware::module;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use spin::Mutex;

const ENVELOPE_HEADER: usize = 84;
const MAX_MODULE_IMAGE: usize = 16 * 1024 * 1024;
const MODULE_ARENA_BASE: u64 = 0xffff_f000_0000_0000;
const MODULE_ARENA_END: u64 = MODULE_ARENA_BASE + 0x4_0000_0000; // 16 GiB

static NEXT_MODULE_VA: AtomicU64 = AtomicU64::new(MODULE_ARENA_BASE);
static PENDING_INITS: Mutex<Vec<(&'static str, u64)>> = Mutex::new(Vec::new());

const SHF_WRITE: u64 = 0x1;
const SHF_ALLOC: u64 = 0x2;
const SHF_EXECINSTR: u64 = 0x4;
const SHT_SYMTAB: u32 = 2;
const SHT_RELA: u32 = 4;

fn le16(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(off..off + 2)?.try_into().ok()?))
}
fn le32(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(off..off + 4)?.try_into().ok()?))
}
fn le64(b: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(off..off + 8)?.try_into().ok()?))
}
fn align_up(v: u64, align: u64) -> Option<u64> {
    let a = align.max(1);
    let rem = v % a;
    Some(if rem == 0 { v } else { v.checked_add(a - rem)? })
}
fn cstr<'a>(data: &'a [u8], off: usize) -> Option<&'a str> {
    let start = data.get(off..)?;
    let end = start.iter().position(|&b| b == 0)?;
    core::str::from_utf8(&start[..end]).ok()
}

pub struct Section {
    pub sh_type: u32,
    pub sh_flags: u64,
    pub sh_offset: usize,
    pub sh_size: usize,
    pub sh_link: u32,
    pub sh_info: u32,
    pub sh_addralign: u64,
    pub sh_entsize: usize,
    pub va: u64,
}

fn parse_section(bytes: &[u8], idx: usize) -> Option<Section> {
    let shoff = le64(bytes, 40)? as usize;
    let shentsize = le16(bytes, 58)? as usize;
    let shnum = le16(bytes, 60)? as usize;
    if idx >= shnum || shentsize < 64 {
        return None;
    }
    let off = shoff.checked_add(idx.checked_mul(shentsize)?)?;
    if off + 64 > bytes.len() {
        return None;
    }
    Some(Section {
        sh_type: le32(bytes, off + 4)?,
        sh_flags: le64(bytes, off + 8)?,
        sh_offset: le64(bytes, off + 24)? as usize,
        sh_size: le64(bytes, off + 32)? as usize,
        sh_link: le32(bytes, off + 40)?,
        sh_info: le32(bytes, off + 44)?,
        sh_addralign: le64(bytes, off + 48)?,
        sh_entsize: le64(bytes, off + 56)? as usize,
        va: 0,
    })
}

/// RAII cleanup for a partially mapped module image: unmaps and frees every
/// page/frame unless disarmed after the module is fully registered.
#[cfg(target_arch = "x86_64")]
struct MappedModule {
    base: u64,
    frames: Vec<u64>,
    mapped: Vec<bool>,
    released: Vec<bool>,
    armed: bool,
}

#[cfg(target_arch = "x86_64")]
impl Drop for MappedModule {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        use crate::arch::xshim::{PhysAddr, VirtAddr};
        use crate::memory::paging::unmap_page_kernel;
        use crate::x86_crate_shim::structures::paging::Page;
        let mut unmapped_any = false;
        let mut to_free: Vec<u64> = Vec::new();
        for i in 0..self.frames.len() {
            if self.released[i] {
                continue;
            }
            let phys = self.frames[i];
            if self.mapped[i] {
                let page = Page::containing_address(VirtAddr::new(
                    self.base + (i as u64) * 4096,
                ));
                if unmap_page_kernel(page).is_ok() {
                    self.mapped[i] = false;
                    unmapped_any = true;
                    to_free.push(phys);
                }
                // If unmap failed the page may still be mapped: leak the frame
                // rather than risk freeing memory still reachable by the CPU.
            } else {
                to_free.push(phys);
            }
        }
        if !to_free.is_empty() {
            crate::sync::with_irqs_disabled(|token| {
                for phys in to_free {
                    let frame =
                        crate::memory::PhysFrame::containing_address(PhysAddr::new(phys));
                    crate::memory::free_frame(token, frame);
                }
            });
        }
        if unmapped_any {
            crate::memory::shootdown_range(
                self.base,
                self.base + (self.frames.len() as u64) * 4096,
            );
        }
    }
}

/// Load a signed kernel module envelope and queue its init symbol.
pub fn load_signed_module(name: &'static str, bytes: &[u8]) -> Result<u64, &'static str> {
    if bytes.len() < ENVELOPE_HEADER + 64 || &bytes[0..4] != b"KMOD" {
        return Err("bad KMOD envelope");
    }
    if le32(bytes, 4) != Some(1) {
        return Err("unsupported KMOD version");
    }
    let payload_len = le32(bytes, 80).ok_or("truncated KMOD header")? as usize;
    let payload_start = ENVELOPE_HEADER;
    let payload_end = payload_start
        .checked_add(payload_len)
        .ok_or("KMOD payload overflow")?;
    if payload_len == 0 || payload_end > bytes.len() || payload_len > MAX_MODULE_IMAGE {
        return Err("invalid KMOD payload length");
    }
    let payload = &bytes[payload_start..payload_end];
    let key_id: [u8; 8] = bytes[8..16].try_into().map_err(|_| "bad key id")?;
    let signature: [u8; 64] = bytes[16..80].try_into().map_err(|_| "bad signature")?;
    match crate::crypto::verify_signature(&key_id, &signature, payload) {
        crate::crypto::VerifyResult::Valid => {}
        _ => return Err("module signature rejected"),
    }
    load_elf_module(name, payload)
}

/// Load an already-authenticated ELF64 `ET_REL` image.
pub fn load_elf_module(name: &'static str, bytes: &[u8]) -> Result<u64, &'static str> {
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = (name, bytes);
        return Err("kernel modules are x86-64 only");
    }
    #[cfg(target_arch = "x86_64")]
    {
        use crate::arch::xshim::{PageTableFlags, PhysFrame as X86PhysFrame, Size4KiB, VirtAddr};
        use crate::memory::paging::{map_page_kernel, unmap_page_kernel};
        use crate::x86_crate_shim::structures::paging::Page;

        module::validate_image(bytes)?;
        let shnum = le16(bytes, 60).ok_or("bad ELF header")? as usize;
        let mut sections: Vec<Section> = Vec::with_capacity(shnum);
        for i in 0..shnum {
            sections.push(parse_section(bytes, i).ok_or("bad section header")?);
        }

        // Lay out allocatable sections page-aligned in a fresh virtual range.
        let mut cursor = 0u64;
        for sec in sections.iter_mut() {
            if sec.sh_flags & SHF_ALLOC == 0 || sec.sh_size == 0 {
                continue;
            }
            cursor = align_up(cursor, sec.sh_addralign.max(4096)).ok_or("align overflow")?;
            sec.va = cursor;
            let size = sec.sh_size as u64;
            if sec.sh_type != 8 {
                // SHT_NOBITS occupies zero file bytes; still consumes VA.
                if sec.sh_offset.checked_add(sec.sh_size).map_or(true, |e| e > bytes.len()) {
                    return Err("section out of file bounds");
                }
            }
            cursor = cursor.checked_add(size).ok_or("module layout overflow")?;
        }
        let total = align_up(cursor, 4096).ok_or("module size overflow")?;
        if total == 0 || total > MAX_MODULE_IMAGE as u64 {
            return Err("module too large");
        }
        let pages = (total / 4096) as usize;
        let base = NEXT_MODULE_VA.fetch_add(total, Ordering::AcqRel);
        if base.checked_add(total).map_or(true, |e| e > MODULE_ARENA_END) {
            return Err("module arena exhausted");
        }

        let mut frames: Vec<u64> = Vec::with_capacity(pages);
        let alloc_result = crate::sync::with_irqs_disabled(|token| {
            for _ in 0..pages {
                let frame = crate::memory::allocate_frame(token).map_err(|_| "out of memory")?;
                frames.push(frame.start_address.as_u64());
            }
            Ok::<(), &'static str>(())
        });
        if let Err(err) = alloc_result {
            crate::sync::with_irqs_disabled(|token| {
                for phys in frames {
                    let frame = crate::memory::PhysFrame::containing_address(
                        crate::arch::xshim::PhysAddr::new(phys),
                    );
                    crate::memory::free_frame(token, frame);
                }
            });
            return Err(err);
        }

        // From here on every early return must unmap and free the pages/frames
        // and flush stale TLB entries; the guard disarms only on success.
        let mut image = MappedModule {
            base,
            frames,
            mapped: alloc::vec![false; pages],
            released: alloc::vec![false; pages],
            armed: true,
        };
        let rw_nx = PageTableFlags::PRESENT | PageTableFlags::WRITABLE | PageTableFlags::NO_EXECUTE;
        for i in 0..pages {
            let phys = image.frames[i];
            let va = base + (i as u64) * 4096;
            let page = Page::containing_address(VirtAddr::new(va));
            let frame = X86PhysFrame::<Size4KiB>::containing_address(
                crate::arch::xshim::PhysAddr::new(phys),
            );
            if let Err(err) = map_page_kernel(page, frame, rw_nx) {
                return Err(err);
            }
            image.mapped[i] = true;
        }

        // Zero the whole range from the HHDM side so NOBITS and padding are clean.
        for phys in &image.frames {
            let dst = crate::memory::phys_to_virt(*phys) as *mut u8;
            // SAFETY: freshly allocated 4 KiB frame, HHDM mapped.
            unsafe { core::ptr::write_bytes(dst, 0, 4096) };
        }

        // Copy file-backed allocatable sections.
        for sec in &sections {
            if sec.sh_flags & SHF_ALLOC == 0 || sec.sh_size == 0 || sec.sh_type == 8 {
                continue;
            }
            let dst = (base + sec.va) as *mut u8;
            // SAFETY: destination lies in the freshly mapped RW module range.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    bytes.as_ptr().add(sec.sh_offset),
                    dst,
                    sec.sh_size,
                );
            }
        }

        let mut init_symbol: Option<u64> = None;
        if let Some((symtab_idx, symtab)) = sections.iter().enumerate().find(|(_, s)| s.sh_type == SHT_SYMTAB) {
            let strtab = sections
                .get(symtab.sh_link as usize)
                .ok_or("bad strtab index")?;
            let strtab_bytes = bytes
                .get(strtab.sh_offset..strtab.sh_offset + strtab.sh_size)
                .ok_or("bad strtab bounds")?;
            let entsize = if symtab.sh_entsize >= 24 { symtab.sh_entsize } else { 24 };
            let count = symtab.sh_size / entsize;
            let mut symvals: Vec<Option<u64>> = Vec::with_capacity(count);
            for i in 0..count {
                let off = symtab.sh_offset + i * entsize;
                let st_name = le32(bytes, off + 0).unwrap_or(0) as usize;
                let st_shndx = le16(bytes, off + 6).unwrap_or(0) as usize;
                let st_value = le64(bytes, off + 8).unwrap_or(0);
                let st_type = (bytes.get(off + 4).copied().unwrap_or(0)) & 0xF;
                if st_type == 3 && st_name == 0 {
                    // STT_SECTION: value is the section base.
                    symvals.push(sections.get(st_shndx).map(|s| base + s.va));
                } else if st_shndx == 0 {
                    let name_str = cstr(strtab_bytes, st_name).unwrap_or("");
                    symvals.push(module::lookup_export(name_str));
                } else if let Some(sec) = sections.get(st_shndx) {
                    symvals.push(Some(base + sec.va + st_value));
                } else {
                    symvals.push(None);
                }
            }

            // Apply SHT_RELA relocations.
            for (_, rela) in sections.iter().enumerate().filter(|(_, s)| s.sh_type == SHT_RELA) {
                let target_idx = rela.sh_info as usize;
                let Some(target) = sections.get(target_idx) else { continue };
                if target.sh_flags & SHF_ALLOC == 0 {
                    continue;
                }
                let entsize = if rela.sh_entsize >= 24 { rela.sh_entsize } else { 24 };
                let count = rela.sh_size / entsize;
                for i in 0..count {
                    let off = rela.sh_offset + i * entsize;
                    let r_offset = le64(bytes, off).ok_or("bad rela")?;
                    let r_info = le64(bytes, off + 8).ok_or("bad rela")?;
                    let r_addend = le64(bytes, off + 16).ok_or("bad rela")? as i64;
                    let sym_idx = (r_info >> 32) as usize;
                    let r_type = (r_info & 0xFFFF_FFFF) as u32;
                    let loc = base + target.va + r_offset;
                    if r_offset as usize >= target.sh_size {
                        return Err("relocation outside section");
                    }
                    let Some(sval) = symvals.get(sym_idx).copied().flatten() else {
                        if r_type == 0 {
                            continue;
                        }
                        return Err("unresolved module symbol");
                    };
                    let value = sval.wrapping_add(r_addend as u64);
                    match r_type {
                        0 => {}
                        1 => unsafe { (loc as *mut u64).write_unaligned(value) },
                        2 | 4 => {
                            // R_X86_64_PC32 / PLT32
                            let disp = sval
                                .wrapping_add(r_addend as u64)
                                .wrapping_sub(loc) as i64;
                            if disp < i32::MIN as i64 || disp > i32::MAX as i64 {
                                return Err("PC32 relocation overflow");
                            }
                            unsafe { (loc as *mut i32).write_unaligned(disp as i32) };
                        }
                        10 => {
                            if value > u32::MAX as u64 {
                                return Err("R_X86_64_32 overflow");
                            }
                            unsafe { (loc as *mut u32).write_unaligned(value as u32) };
                        }
                        11 => {
                            let v = value as i64;
                            if v < i32::MIN as i64 || v > i32::MAX as i64 {
                                return Err("R_X86_64_32S overflow");
                            }
                            unsafe { (loc as *mut i32).write_unaligned(v as i32) };
                        }
                        _ => return Err("unsupported relocation type"),
                    }
                }
            }

            // W^X final protection: RX for executable, R+NX for rodata,
            // RW+NX for writable data. Sections are page aligned, so a page
            // never mixes code and data.
            let mut page_flags = alloc::vec![PageTableFlags::PRESENT | PageTableFlags::NO_EXECUTE; pages];
            for sec in &sections {
                if sec.sh_flags & SHF_ALLOC == 0 || sec.sh_size == 0 {
                    continue;
                }
                let flags = if sec.sh_flags & SHF_WRITE != 0 {
                    PageTableFlags::PRESENT | PageTableFlags::WRITABLE | PageTableFlags::NO_EXECUTE
                } else if sec.sh_flags & SHF_EXECINSTR != 0 {
                    PageTableFlags::PRESENT
                } else {
                    PageTableFlags::PRESENT | PageTableFlags::NO_EXECUTE
                };
                let start_page = (sec.va / 4096) as usize;
                let end_page = ((sec.va + sec.sh_size as u64 - 1) / 4096) as usize;
                for p in start_page..=end_page.min(pages - 1) {
                    page_flags[p] = flags;
                }
            }
            for (i, flags) in page_flags.into_iter().enumerate() {
                let page = Page::containing_address(VirtAddr::new(base + (i as u64) * 4096));
                let frame = match unmap_page_kernel(page) {
                    Ok(frame) => {
                        image.mapped[i] = false;
                        frame
                    }
                    Err(_) => return Err("unmap module page"),
                };
                if let Err(err) = map_page_kernel(page, frame, flags) {
                    // The page is currently unmapped: free this frame exactly
                    // once and mark it released so Drop does not double-free it.
                    let phys = image.frames[i];
                    image.released[i] = true;
                    crate::sync::with_irqs_disabled(|token| {
                        let frame = crate::memory::PhysFrame::containing_address(
                            crate::arch::xshim::PhysAddr::new(phys),
                        );
                        crate::memory::free_frame(token, frame);
                    });
                    return Err(err);
                }
                image.mapped[i] = true;
            }
            crate::memory::shootdown_range(base, base + total);

            // Queue init symbol.
            for i in 0..count {
                let off = symtab.sh_offset + i * entsize;
                let st_name = le32(bytes, off + 0).unwrap_or(0) as usize;
                let st_shndx = le16(bytes, off + 6).unwrap_or(0) as usize;
                if st_shndx == 0 || symtab_idx == usize::MAX {
                    continue;
                }
                let name_str = cstr(strtab_bytes, st_name).unwrap_or("");
                if name_str == "init" || name_str == "module_init" {
                    if let Some(addr) = symvals.get(i).copied().flatten() {
                        init_symbol = Some(addr);
                        break;
                    }
                }
            }
        }

        module::validate_image(bytes)?;
        module::register_loadable(name, bytes)
            .map_err(|_| "module registration failed")?;
        if let Some(addr) = init_symbol {
            PENDING_INITS.lock().push((name, addr));
        }
        image.armed = false;
        Ok(base)
    }
}

/// Selftest: load the signed KMOD test image embedded by
/// `tools/kmod-selftest/build_kmod.py`. Its `init` returns 0 only if the
/// `R_X86_64_PC32` relocation to the rodata constant was applied correctly.
#[cfg(feature = "selftest")]
pub fn run_selftest() {
    use crate::hardware::kmod_selftest_image::{KEY_ID, KMOD_IMAGE, PUBLIC_KEY};
    let _ = crate::crypto::register_trusted_key(KEY_ID, PUBLIC_KEY, "kmod-selftest");
    match load_signed_module("kmod_selftest", KMOD_IMAGE) {
        Ok(base) => crate::serial_println!("[kmod-selftest] loaded at {:#x}", base),
        Err(err) => crate::serial_println!("[kmod-selftest] load failed: {}", err),
    }
}

/// Execute queued module init functions. Called during the hardware stage,
/// once the scheduler and VFS are ready.
pub fn run_pending_inits() -> usize {    let pending: Vec<(&'static str, u64)> = {
        let mut guard = PENDING_INITS.lock();
        core::mem::take(&mut *guard)
    };
    let mut count = 0;
    for (name, addr) in pending {
        // SAFETY: address is a validated module `init`/`module_init` symbol
        // in an RX-mapped module page.
        let init: fn() -> i32 = unsafe { core::mem::transmute(addr) };
        let rc = init();
        if rc == 0 {
            log::info!("[kmod] {} init ok", name);
            count += 1;
        } else {
            log::error!("[kmod] {} init failed: {}", name, rc);
            module::mark_failed(name);
        }
    }
    count
}
