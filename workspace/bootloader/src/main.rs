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

#![no_std]
#![no_main]

extern crate alloc;

use core::fmt::Write;

use uefi::{
    mem::memory_map::{MemoryAttribute, MemoryDescriptor, MemoryMap, MemoryType},
    prelude::*,
    proto::{
        console::gop::{GraphicsOutput, ModeInfo, PixelFormat},
        loaded_image::LoadedImage,
        media::file::{File, FileAttribute, FileInfo, FileMode},
    },
    table::cfg::ConfigTableEntry,
};

mod boot_plan;
mod cpu;
mod elf;
mod env;
mod graphics;
mod memory;
mod memory_map;
mod module_name;
mod modules;
mod page_tables;
mod paging;

// FileInfo requires 8-byte alignment; a plain [u8; N] does not promise it.
#[repr(align(8))]
struct InfoBuffer([u8; 512]);

static COM1_READY: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Panic handler that never touches UEFI firmware services.
///
/// `uefi`'s built-in handler (feature `panic_handler`) prints through the
/// Output protocol, which dereferences the Boot Services table. EDK2 sets
/// `gBS = NULL` during `ExitBootServices`, so a panic raised on the handoff
/// path jumps into unmapped memory and takes QEMU down with it. It also spins
/// 300 M times before giving up, which is the "very slow" stall.
///
/// COM1 (0x3F8) and the QEMU debug port (0xE9) are plain I/O ports: valid
/// before, during and after ExitBootServices.
#[panic_handler]
fn panic_handler(info: &core::panic::PanicInfo) -> ! {
    unsafe { core::arch::asm!("cli", options(nomem, nostack)) };

    // The debug port needs no handshake, so it still works if the UART is
    // wedged or was never initialised on this boot path.
    for &b in b"[boot] PANIC: " {
        unsafe { core::arch::asm!("out 0xe9, al", in("al") b, options(nomem, nostack)) };
    }
    let _ = write!(PanicPort, "{info}");
    for &b in b"\r\n[boot] HALTED\r\n" {
        unsafe { core::arch::asm!("out 0xe9, al", in("al") b, options(nomem, nostack)) };
    }

    // Avoid polling an uninitialized UART: the debug-port copy above is
    // available throughout the handoff and is the authoritative panic log.
    if COM1_READY.load(core::sync::atomic::Ordering::Acquire) {
        unsafe { write_com1(b"[boot] PANIC: ") };
        let mut copy = [0u8; 256];
        let mut n = 0usize;
        {
            let mut sink = CharSink(&mut copy, &mut n);
            let _ = write!(sink, "{info}");
        }
        let message_len = n.min(copy.len() - 2);
        copy[message_len] = b'\r';
        copy[message_len + 1] = b'\n';
        unsafe { write_com1(&copy[..message_len + 2]) };
    }

    loop {
        unsafe { core::arch::asm!("hlt", options(nomem, nostack)) };
    }
}

/// `core::fmt::Write` sink that mirrors each byte to the QEMU debug port.
struct PanicPort;

impl Write for PanicPort {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        for &b in s.as_bytes() {
            unsafe { core::arch::asm!("out 0xe9, al", in("al") b, options(nomem, nostack)) };
        }
        Ok(())
    }
}

/// `core::fmt::Write` sink that copies formatted bytes into a fixed buffer.
struct CharSink<'a>(&'a mut [u8], &'a mut usize);

impl Write for CharSink<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        for &b in s.as_bytes() {
            if *self.1 >= self.0.len() {
                return Ok(());
            }
            self.0[*self.1] = b;
            *self.1 += 1;
        }
        Ok(())
    }
}

use boot_plan::DirectMapPlan;
use memory::{BootError, BootMemory, BootResult};
use memory_map::{MemoryMapBuilder, PhysicalRange, MAX_MEMORY_REGIONS, PAGE_SIZE};
use strat9_abi::boot::{KernelArgs, MemoryKind, MemoryRegion};

#[entry]
fn efi_main() -> Status {
    match boot_kernel() {
        Ok(()) => Status::SUCCESS,
        Err(error) => {
            uefi::system::with_stdout(|stdout| {
                let _ = writeln!(
                    stdout,
                    "[boot] ERROR: {}: {:?}",
                    error.operation, error.status
                );
            });
            error.status
        }
    }
}

fn boot_kernel() -> BootResult<()> {
    let mut boot_timer = BootTimer::new();
    // Own permanent allocations before opening other resources, so an error
    // return closes files and drops temporary buffers before freeing their pages.
    let mut boot_memory = BootMemory::new();

    // TODO : add Vergen here
    uefi::system::with_stdout(|stdout| {
        let _ = writeln!(stdout, "Strat9-OS bootloader UEFI mode, version 0.1.0.");
        let _ = writeln!(
            stdout,
            "Copyright (C) 2024-26 Guillaume Gielly. Licenced under the GPL version 3."
        );
    });

    boot_timer.announce_tsc();
    boot_timer.mark_uefi("start");

    // Check the CPU and locate every byte of the EFI transition image.
    let cpu_features = cpu::detect().map_err(BootError::invalid)?;
    boot_timer.mark_uefi("CPU features detected");
    let image_handle = uefi::boot::image_handle();
    let loader_image = {
        let image = uefi::boot::open_protocol_exclusive::<LoadedImage>(image_handle)
            .map_err(|error| BootError::firmware("loaded EFI image", error.status()))?;
        let (base, size) = image.info();
        PhysicalRange {
            base: base as u64,
            size,
        }
    };
    let transition = paging::context_switch as *const () as u64;
    if transition < loader_image.base
        || transition >= loader_image.end().map_err(BootError::invalid)?
    {
        return Err(BootError::invalid(
            "transition code is outside the loaded EFI image",
        ));
    }
    // Open filesystem.
    let mut fs = uefi::boot::get_image_file_system(image_handle)
        .map_err(|error| BootError::firmware("open boot filesystem", error.status()))?;
    let mut volume = (*fs)
        .open_volume()
        .map_err(|error| BootError::firmware("open boot volume", error.status()))?;

    uefi::system::with_stdout(|stdout| {
        let _ = writeln!(stdout, "[boot] The filesystem is OK");
    });

    //  kernel file
    let mut file = volume
        .open(
            cstr16!("\\boot\\kernel.elf"),
            FileMode::Read,
            FileAttribute::empty(),
        )
        .map_err(|error| BootError::firmware("open kernel.elf", error.status()))?
        .into_regular_file()
        .ok_or_else(|| BootError::invalid("kernel.elf is not a regular file"))?;

    let mut file_info_buf = InfoBuffer([0; 512]);
    let file_info = file
        .get_info::<FileInfo>(&mut file_info_buf.0)
        .map_err(|error| BootError::firmware("kernel file information", error.status()))?;
    let file_size = file_info.file_size() as usize;

    uefi::system::with_stdout(|stdout| {
        let _ = writeln!(stdout, "[boot] kernel.elf: {} bytes", file_size);
    });

    // Read kernel into memory
    let mut buf = alloc::vec::Vec::new();
    buf.try_reserve_exact(file_size)
        .map_err(|_| BootError::out_of_resources("kernel file buffer"))?;
    buf.resize(file_size, 0u8);
    let mut offset = 0usize;
    while offset < file_size {
        // UEFI allows short reads: keep reading until the advertised size is
        // covered instead of treating a partial read as a truncated file.
        let read = file
            .read(&mut buf[offset..])
            .map_err(|error| BootError::firmware("read kernel.elf", error.status()))?;
        if read == 0 {
            return Err(BootError::invalid(
                "kernel.elf ended before its advertised size",
            ));
        }
        offset += read.min(file_size - offset);
    }
    drop(file);

    uefi::system::with_stdout(|stdout| {
        let _ = writeln!(stdout, "[boot] Kernel loaded OK");
    });

    uefi::system::with_stdout(|stdout| {
        let _ = writeln!(stdout, "[boot] Parsing kernel ELF file...");
    });

    let mut elf_info = elf::parse_elf64(&buf).map_err(BootError::invalid)?;
    boot_timer.mark_uefi("kernel ELF parsed");
    let kernel_allocation = boot_memory.allocate_preferred(
        elf_info.phys_base,
        elf_info.image_size(),
        "kernel image pages",
    )?;
    // SAFETY: UEFI reserved this whole image before any segment is written.
    // The source Vec is a separate, still-live UEFI allocation.
    unsafe { elf_info.load_into(&buf, kernel_allocation) }.map_err(BootError::invalid)?;

    // Keep a copy of the original ELF file for the kernel's panic symbol
    // resolver. The loaded PT_LOAD image does not contain the ELF section
    // table, so it cannot be used to recover .symtab/.strtab later.
    let kernel_elf_allocation = boot_memory.allocate(file_size as u64, "kernel ELF symbols")?;
    unsafe {
        core::ptr::copy_nonoverlapping(
            buf.as_ptr(),
            kernel_elf_allocation.base as *mut u8,
            file_size,
        );
    }
    let kernel_elf_base = kernel_elf_allocation.base;
    drop(buf);

    uefi::system::with_stdout(|stdout| {
        let _ = writeln!(
            stdout,
            "[boot] ELF: entry=0x{:x}, {} segments, phys_end=0x{:x}",
            elf_info.entry, elf_info.segment_count, elf_info.phys_end
        );
    });

    // Load modules
    let module_list = modules::load_modules(&mut volume, &mut boot_memory)?;
    boot_timer.mark_uefi("modules loaded");

    uefi::system::with_stdout(|stdout| {
        let _ = writeln!(stdout, "[boot] Modules: {}", module_list.len());
    });

    let framebuffer = select_framebuffer();
    let fb_phys = framebuffer.physical;
    let fb_width = framebuffer.width;
    let fb_height = framebuffer.height;
    let fb_stride = framebuffer.stride;
    // GOP `Rgb`/`Bgr` are 32-bit 8:8:8:8 pixels: one byte per channel. The
    // `Bitmask` format (arbitrary widths/shifts) is rejected in gop_geometry.
    let fb_bpp = if fb_phys == 0 { 0 } else { 32 };
    let fb_mask_size = if fb_phys == 0 { 0 } else { 8 };

    // Get ACPI RSDP
    let rsdp_addr = uefi::system::with_config_table(|tables| {
        tables
            .iter()
            .find(|e| e.guid == ConfigTableEntry::ACPI2_GUID)
            .or_else(|| {
                tables
                    .iter()
                    .find(|e| e.guid == ConfigTableEntry::ACPI_GUID)
            })
            .map(|e| e.address as u64)
            .unwrap_or(0)
    });

    // Optional boot configuration: `/boot/strat9.cfg` on the same ESP as
    // kernel.elf. One `key=value` per line, `#` starts a comment. Because the
    // kernel's `env_get` returns the FIRST match, these lines are written
    // before the loader defaults and therefore override them. This is how a
    // machine is switched to `console.mode=lite` (or `serial`) without
    // rebuilding: edit the file on the ESP.
    //
    // 4 KiB: the shipped validation profiles (`s9vm-selftest.cfg`, ~2.6 KiB
    // with its commented phase list) and `strat9.cfg` must fit without losing
    // the active lines at the end of the file.
    const MAX_BOOT_CONFIG: usize = 4096;
    let mut boot_cfg = alloc::vec::Vec::new();
    match volume.open(
        cstr16!("\\boot\\strat9.cfg"),
        FileMode::Read,
        FileAttribute::empty(),
    ) {
        Ok(handle) => {
            if let Some(mut cfg_file) = handle.into_regular_file() {
                let mut cfg_buf = [0u8; MAX_BOOT_CONFIG];
                let mut cfg_len = 0usize;
                let mut read_error = None;
                while cfg_len < cfg_buf.len() {
                    match cfg_file.read(&mut cfg_buf[cfg_len..]) {
                        Ok(0) => break,
                        Ok(n) => {
                            let remaining = cfg_buf.len() - cfg_len;
                            let n = n.min(remaining);
                            if n == 0 {
                                break;
                            }
                            cfg_len += n;
                        }
                        Err(error) => {
                            read_error = Some(error.status());
                            break;
                        }
                    }
                }
                if let Some(status) = read_error {
                    uefi::system::with_stdout(|stdout| {
                        let _ = writeln!(stdout, "[boot] strat9.cfg read failed: {}", status);
                    });
                } else if cfg_len != 0 {
                    // This is the only boot-path allocation not protected
                    // against OOM: skip the config rather than panic.
                    if boot_cfg.try_reserve(cfg_len).is_ok() {
                        boot_cfg.extend_from_slice(&cfg_buf[..cfg_len]);
                    } else {
                        uefi::system::with_stdout(|stdout| {
                            let _ = writeln!(
                                stdout,
                                "[boot] strat9.cfg skipped: out of memory"
                            );
                        });
                    }
                }
            }
        }
        Err(_) => {
            // Absent config is the normal case, not an error.
        }
    }
    if boot_cfg.len() == MAX_BOOT_CONFIG {
        uefi::system::with_stdout(|stdout| {
            let _ = writeln!(
                stdout,
                "[boot] strat9.cfg truncated at {} bytes",
                MAX_BOOT_CONFIG
            );
        });
    }

    // Build the loader-owned defaults first in a private buffer so user
    // configuration can never crowd out mandatory handoff keys such as
    // loader.paging (which tells the kernel to retire UEFI identity code).
    let mut loader_env = [0u8; 512];
    let mut loader_len = 0usize;
    let loader_limit = loader_env.len() - 1;
    let mut loader_ok = true;
    {
        let mut push_loader =
            |line: &str| env::push_line(&mut loader_env, &mut loader_len, loader_limit, line);
        loader_ok &= push_loader("loader=strat9-bootloader-uefi");
        loader_ok &= push_loader("loader.version=0.1.0");
        loader_ok &= push_loader("loader.paging=wx-uc-v1");

        let mut tmp = [0u8; 32];

        let mut w = buf_str(&mut tmp);
        let _ = write!(w, "fb.phys=0x{:x}", fb_phys);
        loader_ok &= push_loader(w.as_str());

        let mut w = buf_str(&mut tmp);
        let fb_virt = if fb_phys == 0 {
            0
        } else {
            paging::FRAMEBUFFER_BASE + (fb_phys & (PAGE_SIZE - 1))
        };
        let _ = write!(w, "fb.virt=0x{:x}", fb_virt);
        loader_ok &= push_loader(w.as_str());

        let mut w = buf_str(&mut tmp);
        let _ = write!(w, "fb.width={}", fb_width);
        loader_ok &= push_loader(w.as_str());

        let mut w = buf_str(&mut tmp);
        let _ = write!(w, "fb.height={}", fb_height);
        loader_ok &= push_loader(w.as_str());

        let mut w = buf_str(&mut tmp);
        let _ = write!(w, "fb.stride={}", fb_stride);
        loader_ok &= push_loader(w.as_str());

        let mut w = buf_str(&mut tmp);
        let _ = write!(w, "fb.bpp={}", fb_bpp);
        loader_ok &= push_loader(w.as_str());

        let mut w = buf_str(&mut tmp);
        let _ = write!(w, "acpi.rsdp=0x{:x}", rsdp_addr);
        loader_ok &= push_loader(w.as_str());

        loader_ok &= push_loader("console=ttyS0");
        loader_ok &= push_loader("console.baud=115200");

        let mut w = buf_str(&mut tmp);
        let _ = write!(w, "kernel.entry=0x{:x}", elf_info.entry);
        loader_ok &= push_loader(w.as_str());
    }
    if !loader_ok {
        return Err(BootError::invalid(
            "loader environment exceeds its fixed buffer",
        ));
    }

    // Build environment string: user configuration first (first match wins in
    // the kernel parser), then the mandatory loader defaults.
    let mut env_buf = [0u8; env::CAPACITY];
    let mut env_len: usize = 0;
    let user_limit = env_buf.len() - 1 - loader_len;
    let mut user_truncated = false;

    for raw in boot_cfg.split(|b| *b == b'\n') {
        let line = match core::str::from_utf8(raw) {
            Ok(line) => line.trim_end_matches('\r').trim(),
            Err(_) => continue,
        };
        if line.is_empty() || line.starts_with('#') || !line.contains('=') {
            continue;
        }
        // Reject control bytes (including NUL, which would make the kernel
        // stop parsing the environment early while env_len still counts
        // the rest) and keys that belong to the loader's own contract.
        if line.bytes().any(|b| b.is_ascii_control()) {
            continue;
        }
        let key = line.split('=').next().unwrap_or("").trim();
        if reserved_loader_key(key) {
            uefi::system::with_stdout(|stdout| {
                let _ = writeln!(
                    stdout,
                    "[boot] strat9.cfg: ignoring loader-owned key '{}'",
                    key
                );
            });
            continue;
        }
        if !env::push_line(&mut env_buf, &mut env_len, user_limit, line) {
            user_truncated = true;
            break;
        }
    }
    let env_limit = env_buf.len() - 1;
    if !env::push_raw(
        &mut env_buf,
        &mut env_len,
        env_limit,
        &loader_env[..loader_len],
    ) {
        return Err(BootError::invalid("loader environment does not fit"));
    }
    env::write_nul(&mut env_buf, env_len);
    if user_truncated {
        uefi::system::with_stdout(|stdout| {
            let _ = writeln!(
                stdout,
                "[boot] strat9.cfg truncated to preserve loader environment"
            );
        });
    }
    // Reaching this bound means the environment exactly filled or lost a
    // config line; loader defaults are already guaranteed inside it.
    if env_len >= env_buf.len() - 1 {
        uefi::system::with_stdout(|stdout| {
            let _ = writeln!(
                stdout,
                "[boot] environment truncated at {} bytes",
                env_buf.len() - 1
            );
        });
    }
    let env_total_size = env_len + 1;

    // Allocate every object that must survive the firmware before leaving UEFI.
    let stack_size: u64 = 64 * 1024;
    // One extra page below the usable stack: left unmapped in the new page
    // tables as an overflow guard (the kernel entry stub runs on this stack).
    let stack = boot_memory.allocate(stack_size + PAGE_SIZE, "kernel transition stack")?;
    let stack_guard = PhysicalRange {
        base: stack.base,
        size: PAGE_SIZE,
    };
    let stack_base = stack.base + PAGE_SIZE;
    let module_table_size = modules::module_table_size();
    let module_table = boot_memory.allocate(module_table_size, "module table pages")?;
    let module_table_base = module_table.base;
    // SAFETY: the page allocation covers the complete fixed-capacity table.
    unsafe { modules::write_module_table(module_list.as_slice(), module_table) }?;
    drop(module_list);

    let environment = boot_memory.allocate(env_total_size as u64, "environment pages")?;
    let env_phys_base = environment.base;
    unsafe {
        core::ptr::copy_nonoverlapping(env_buf.as_ptr(), env_phys_base as *mut u8, env_total_size);
    }
    let args_storage = boot_memory.allocate(
        core::mem::size_of::<KernelArgs>() as u64,
        "kernel arguments page",
    )?;
    let map_storage = boot_memory.allocate(
        (MAX_MEMORY_REGIONS * core::mem::size_of::<MemoryRegion>()) as u64,
        "kernel memory map pages",
    )?;
    let mmap_region_base = map_storage.base;
    let framebuffer_aperture = framebuffer.aperture().map_err(BootError::invalid)?;
    let mut direct_map = DirectMapPlan::new(cpu_features.physical_limit(), loader_image)
        .map_err(BootError::invalid)?;
    let planning_map = uefi::boot::memory_map(MemoryType::LOADER_DATA)
        .map_err(|error| BootError::firmware("direct map planning", error.status()))?;
    boot_timer.mark_uefi("planning memory map acquired");
    let mut write_back = alloc::vec::Vec::<PhysicalRange>::new();
    for entry in planning_map.entries() {
        let region = firmware_region(entry).map_err(BootError::invalid)?;
        if region.size == 0 {
            continue;
        }
        let range = PhysicalRange {
            base: region.base,
            size: region.size,
        };
        if firmware_write_back(entry) {
            write_back
                .try_reserve(1)
                .map_err(|_| BootError::out_of_resources("cache map planning"))?;
            write_back.push(range);
        }
        if needs_direct_mapping(entry.ty) {
            direct_map
                .include(PhysicalRange {
                    base: region.base,
                    size: region.size,
                })
                .map_err(BootError::invalid)?;
        }
    }
    drop(planning_map);
    boot_timer.mark_uefi("planning memory map processed");
    write_back.sort_unstable_by_key(|range| range.base);
    let mut merged = 0;
    for index in 0..write_back.len() {
        let range = write_back[index];
        if merged != 0 && write_back[merged - 1].end().map_err(BootError::invalid)? == range.base {
            write_back[merged - 1].size += range.size;
        } else {
            write_back[merged] = range;
            merged += 1;
        }
    }
    write_back.truncate(merged);
    if framebuffer_aperture.size != 0 {
        direct_map
            .include(framebuffer_aperture)
            .map_err(BootError::invalid)?;
    }
    uefi::system::with_stdout(|stdout| {
        let _ = writeln!(
            stdout,
            "[boot] Initial identity/HHDM: {} GiB, 4 KiB/2 MiB pages, NX, video UC",
            direct_map.end() / boot_plan::GIB
        );
    });
    let mapping_plan = page_tables::MappingPlan {
        direct_map,
        kernel: &elf_info,
        loader_image,
        write_back: &write_back,
        framebuffer: framebuffer_aperture,
        environment,
        guards: core::slice::from_ref(&stack_guard),
    };
    let table_pages = mapping_plan.table_pages().map_err(BootError::invalid)?;
    let table_area = boot_memory.allocate(table_pages * PAGE_SIZE, "page-table arena")?;
    let pml4_phys = unsafe { paging::create_page_tables(table_area, &mapping_plan) }
        .map_err(BootError::invalid)?;
    boot_timer.mark_uefi("page tables built");

    // GOP may use stolen RAM: exclude its whole aperture from the allocator,
    // without making BootMemory responsible for freeing firmware-owned pages.
    let mut reservations = alloc::vec::Vec::new();
    boot_memory.sort_reservations();
    reservations
        .try_reserve_exact(boot_memory.reservations().len() + 1)
        .map_err(|_| BootError::out_of_resources("handoff reservations"))?;
    reservations.extend_from_slice(boot_memory.reservations());
    if framebuffer_aperture.size != 0 {
        if reservations
            .iter()
            .any(|range| page_tables::overlaps(*range, framebuffer_aperture))
        {
            return Err(BootError::invalid("framebuffer overlaps boot allocations"));
        }
        reservations.push(framebuffer_aperture);
    }
    // MemoryMapBuilder walks reservations in ascending address order and may
    // stop at the first range beyond the current firmware descriptor.
    reservations.sort_unstable_by_key(|range| range.base);

    drop(volume);
    drop(fs);
    // Preflight with all permanent reservations present. ExitBootServices obtains
    // its own final map; conversion is repeated below with the same bounded buffer.
    let preview = uefi::boot::memory_map(MemoryType::LOADER_DATA)
        .map_err(|error| BootError::firmware("memory map preflight", error.status()))?;
    boot_timer.mark_uefi("preflight memory map acquired");
    convert_memory_map(&preview, &reservations, map_storage, &mapping_plan)
        .map_err(BootError::invalid)?;
    drop(preview);
    boot_timer.mark_uefi("preflight memory map converted");

    uefi::system::with_stdout(|stdout| {
        let _ = writeln!(stdout, "[boot] ExitBootServices...");
    });

    boot_memory.retain_for_handoff();
    let mmap_iter = unsafe { uefi::boot::exit_boot_services(Some(MemoryType::LOADER_DATA)) };
    // Do this immediately after firmware exit, before even diagnostic I/O.
    unsafe { core::arch::asm!("cli", "cld", options(nostack)) };
    // COM1 is not reconfigured yet; emit through QEMU's non-blocking debug port.
    boot_timer.mark_e9("ExitBootServices returned");

    // No allocations, firmware calls or recoverable returns after this point.
    // Split around the exact owned pages, including every module payload.
    let region_count = convert_memory_map(&mmap_iter, &reservations, map_storage, &mapping_plan)
        .unwrap_or_else(|reason| halt_after_boot_services(reason));
    boot_timer.mark_e9("final memory map converted");

    // Re-initialize serial port after ExitBootServices
    unsafe {
        // UART 16550 initialization
        let base: u16 = 0x3F8;
        core::arch::asm!("out dx, al", in("al") 0x00u8, in("dx") base + 1, options(nomem, nostack)); // Disable interrupts
        core::arch::asm!("out dx, al", in("al") 0x80u8, in("dx") base + 3, options(nomem, nostack)); // Enable DLAB
        core::arch::asm!("out dx, al", in("al") 0x01u8, in("dx") base + 0, options(nomem, nostack)); // Set divisor lo (115200 baud, matches console.baud)
        core::arch::asm!("out dx, al", in("al") 0x00u8, in("dx") base + 1, options(nomem, nostack)); // Set divisor hi
        core::arch::asm!("out dx, al", in("al") 0x03u8, in("dx") base + 3, options(nomem, nostack)); // 8 bits, no parity, one stop
        core::arch::asm!("out dx, al", in("al") 0xC7u8, in("dx") base + 2, options(nomem, nostack)); // Enable FIFO
        core::arch::asm!("out dx, al", in("al") 0x0Bu8, in("dx") base + 4, options(nomem, nostack)); // IRQs enabled, RTS/DSR set

        write_com1(b"[boot] After ExitBootServices, serial OK\r\n");
    }
    COM1_READY.store(true, core::sync::atomic::Ordering::Release);
    boot_timer.mark_com1("serial initialized");

    // Step 11: Build KernelArgs
    let (bss_virt_base, bss_virt_size) = elf_info.bss_range();
    let args = KernelArgs {
        magic: strat9_abi::boot::STRAT9_BOOT_MAGIC,
        abi_version: strat9_abi::boot::STRAT9_BOOT_ABI_VERSION,
        kernel_base: kernel_elf_base,
        kernel_size: file_size as u64,
        acpi_rsdp_base: rsdp_addr,
        memory_map_base: mmap_region_base,
        memory_map_size: region_count as u64 * core::mem::size_of::<MemoryRegion>() as u64,
        framebuffer_addr: fb_phys,
        framebuffer_width: fb_width,
        framebuffer_height: fb_height,
        framebuffer_stride: fb_stride,
        framebuffer_bpp: fb_bpp,
        framebuffer_red_mask_size: fb_mask_size,
        framebuffer_red_mask_shift: framebuffer.red_shift,
        framebuffer_green_mask_size: fb_mask_size,
        framebuffer_green_mask_shift: if fb_phys == 0 { 0 } else { 8 },
        framebuffer_blue_mask_size: fb_mask_size,
        framebuffer_blue_mask_shift: framebuffer.blue_shift,
        hhdm_offset: paging::HHDM_OFFSET,
        cmdline_ptr: env_phys_base,
        cmdline_len: env_total_size as u64,
        modules_base: module_table_base,
        modules_size: module_table_size,
        bss_virt_base,
        bss_virt_size,
    };

    // The handoff itself lives in reserved pages, not on the firmware stack.
    let args_ptr = args_storage.base as *mut KernelArgs;
    unsafe { args_ptr.write(args) };

    unsafe {
        fn hex_str(val: u64, buf: &mut [u8; 18]) -> &[u8] {
            const HEX: &[u8; 16] = b"0123456789abcdef";
            let mut i = 16;
            let mut v = val;
            buf[i] = b'\r';
            buf[17] = b'\n';
            loop {
                i -= 1;
                buf[i] = HEX[(v & 0xf) as usize];
                v >>= 4;
                if i == 0 || v == 0 {
                    break;
                }
            }
            &buf[i..]
        }

        let mut hexbuf: [u8; 18] = [0; 18];
        write_com1(b"[boot] context_switch(\r\n");
        write_com1(b"  pml4=");
        write_com1(hex_str(pml4_phys, &mut hexbuf));
        write_com1(b"  stack=");
        write_com1(hex_str(stack_base + stack_size, &mut hexbuf));
        write_com1(b"  entry=");
        write_com1(hex_str(elf_info.entry, &mut hexbuf));
        write_com1(b"  args=");
        write_com1(hex_str(args_ptr as u64, &mut hexbuf));
        write_com1(b")\r\n");
        write_com1(b"[boot] mmap_base=");
        write_com1(hex_str(mmap_region_base, &mut hexbuf));
        write_com1(b" region_count=");
        write_com1(hex_str(region_count as u64, &mut hexbuf));
        // Print first region type to verify data
        let first_kind = (*(mmap_region_base as *const MemoryRegion)).kind.0;
        write_com1(b" first_kind=");
        write_com1(hex_str(first_kind, &mut hexbuf));
        write_com1(b"\r\n");
        write_com1(b"[boot] Jumping to kernel (pause loop)...\r\n");

        // Small delay to let serial flush
        for _ in 0..100000 {
            core::arch::asm!("pause", options(nomem, nostack));
        }
        boot_timer.mark_com1("handoff pause complete");

        write_com1(b"[boot] Jumping to kernel (after pause)...\r\n");
    }

    unsafe {
        // Every register used by this returning asm block is an explicit input.
        core::arch::asm!(
            "out dx, al", in("dx") 0x3F8u16, in("al") b'>',
            options(nomem, nostack, preserves_flags),
        );
        paging::context_switch(
            pml4_phys,
            stack_base + stack_size,
            elf_info.entry,
            args_ptr as u64,
        );
    }
}

/// Reports elapsed wall time between boot milestones.
///
/// The TSC scale comes from CPUID, so the millisecond figures are comparable
/// across machines. A CPU that reports no frequency keeps raw tick counts
/// rather than printing a duration derived from a guessed scale.
struct BootTimer {
    started: u64,
    previous: u64,
    /// TSC frequency in kHz; 0 means unknown.
    khz: u64,
}

impl BootTimer {
    fn new() -> Self {
        let now = read_tsc();
        Self {
            started: now,
            previous: now,
            khz: cpu::tsc_frequency_khz().unwrap_or(0),
        }
    }

    /// State the TSC scale once, so the timings that follow can be trusted or
    /// explicitly discounted.
    fn announce_tsc(&self) {
        uefi::system::with_stdout(|stdout| {
            if self.khz > 0 {
                let _ = writeln!(
                    stdout,
                    "[boot] TSC: {}.{:03} MHz",
                    self.khz / 1_000,
                    self.khz % 1_000
                );
            } else {
                let _ = writeln!(
                    stdout,
                    "[boot] TSC: frequency unknown, timings stay in ticks"
                );
            }
        });
    }

    fn mark_uefi(&mut self, stage: &str) {
        let now = read_tsc();
        let mut line = [0u8; 128];
        let len = format_timing_line(
            &mut line,
            now - self.started,
            now - self.previous,
            stage,
            self.khz,
        );
        uefi::system::with_stdout(|stdout| {
            let _ =
                stdout.write_str(core::str::from_utf8(&line[..len]).unwrap_or("[boot] timing\n"));
        });
        // Exclude the cost of printing this marker from the next stage.
        self.previous = read_tsc();
    }

    fn mark_e9(&mut self, stage: &str) {
        let now = read_tsc();
        let mut line = [0u8; 128];
        let len = format_timing_line(
            &mut line,
            now - self.started,
            now - self.previous,
            stage,
            self.khz,
        );
        unsafe { write_e9(&line[..len]) };
        self.previous = read_tsc();
    }

    fn mark_com1(&mut self, stage: &str) {
        let now = read_tsc();
        let mut line = [0u8; 128];
        let len = format_timing_line(
            &mut line,
            now - self.started,
            now - self.previous,
            stage,
            self.khz,
        );
        unsafe { write_com1(&line[..len]) };
        // Do not charge serial output time to the next measured operation.
        self.previous = read_tsc();
    }
}

fn format_timing_line(
    line: &mut [u8; 128],
    total: u64,
    delta: u64,
    stage: &str,
    khz: u64,
) -> usize {
    let mut writer = BufWriter { buf: line, pos: 0 };
    if khz > 0 {
        // A kHz scale cancels the milliseconds factor exactly: ms = ticks / kHz.
        // Splitting first keeps the fractional part from losing precision.
        let _ = writeln!(
            writer,
            "[boot +{}.{:03} ms, +{}.{:03} ms] {}\r\n",
            total / khz,
            (total % khz) * 1_000 / khz,
            delta / khz,
            (delta % khz) * 1_000 / khz,
            stage
        );
    } else {
        let _ = writeln!(writer, "[boot +{} ticks, +{}] {}\r\n", total, delta, stage);
    }
    let len = writer.pos;
    drop(writer);
    len
}

fn read_tsc() -> u64 {
    cpu::rdtsc()
}

unsafe fn write_e9(bytes: &[u8]) {
    for &byte in bytes {
        core::arch::asm!("out 0xe9, al", in("al") byte, options(nomem, nostack));
    }
}

struct BufWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> Write for BufWriter<'a> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let bytes = s.as_bytes();
        let end = (self.pos + bytes.len()).min(self.buf.len());
        let len = end - self.pos;
        self.buf[self.pos..end].copy_from_slice(&bytes[..len]);
        self.pos = end;
        Ok(())
    }
}

impl<'a> BufWriter<'a> {
    fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[..self.pos]).unwrap_or("")
    }
}

fn buf_str(buf: &mut [u8]) -> BufWriter<'_> {
    buf.fill(0);
    BufWriter { buf, pos: 0 }
}

/// Convert directly into a preallocated, permanently reserved handoff buffer.
fn convert_memory_map(
    map: &impl MemoryMap,
    reservations: &[PhysicalRange],
    storage: PhysicalRange,
    plan: &page_tables::MappingPlan<'_>,
) -> Result<usize, &'static str> {
    let required = (MAX_MEMORY_REGIONS * core::mem::size_of::<MemoryRegion>()) as u64;
    if storage.base == 0 || storage.base % PAGE_SIZE != 0 || storage.size < required {
        return Err("invalid memory map allocation");
    }
    // SAFETY: callers supply BootMemory's exclusively owned zeroed map allocation.
    // MemoryRegion consists entirely of integer fields, so zero is a valid value.
    let output = unsafe {
        core::slice::from_raw_parts_mut(storage.base as *mut MemoryRegion, MAX_MEMORY_REGIONS)
    };
    let mut builder = MemoryMapBuilder::new(output, reservations)?;
    for entry in map.entries() {
        let region = firmware_region(entry)?;
        if needs_direct_mapping(entry.ty)
            && !plan.direct_map.covers(PhysicalRange {
                base: region.base,
                size: region.size,
            })
        {
            return Err("final firmware map exceeds the prepared HHDM");
        }
        if !plan.agrees_with_firmware(
            PhysicalRange {
                base: region.base,
                size: region.size,
            },
            firmware_write_back(entry),
        ) {
            return Err("final firmware map changed prepared cache attributes");
        }
        builder.push(region)?;
    }
    if builder.len() == 0 {
        return Err("empty firmware memory map");
    }
    Ok(builder.len())
}

/// Keys whose value is part of the loader/kernel contract and must not be
/// overridable from `strat9.cfg` on the ESP.
///
/// The kernel's `env_get` returns the first match, and user configuration is
/// written before loader defaults, so without this filter a config line such
/// as `loader.paging=x` would disable `retire_uefi_identity_code()`.
fn reserved_loader_key(key: &str) -> bool {
    ["loader.", "fb.", "acpi.", "kernel."]
        .iter()
        .any(|prefix| key.starts_with(prefix))
}

fn needs_direct_mapping(ty: MemoryType) -> bool {
    // Include firmware-owned RAM holding ACPI/configuration tables as well as
    // allocatable RAM. Mapping these ranges does not make them reclaimable.
    matches!(
        ty,
        MemoryType::CONVENTIONAL
            | MemoryType::BOOT_SERVICES_CODE
            | MemoryType::BOOT_SERVICES_DATA
            | MemoryType::LOADER_CODE
            | MemoryType::LOADER_DATA
            | MemoryType::RUNTIME_SERVICES_CODE
            | MemoryType::RUNTIME_SERVICES_DATA
            | MemoryType::ACPI_RECLAIM
            | MemoryType::ACPI_NON_VOLATILE
    )
}

fn firmware_region(entry: &MemoryDescriptor) -> Result<MemoryRegion, &'static str> {
    let size = entry
        .page_count
        .checked_mul(PAGE_SIZE)
        .ok_or("firmware memory descriptor size overflow")?;
    let kind = match entry.ty {
        MemoryType::CONVENTIONAL => MemoryKind::Free,
        MemoryType::BOOT_SERVICES_CODE
        | MemoryType::BOOT_SERVICES_DATA
        | MemoryType::LOADER_CODE
        | MemoryType::LOADER_DATA => MemoryKind::Reclaim,
        MemoryType::UNUSABLE => MemoryKind::Bad,
        MemoryType::ACPI_NON_VOLATILE => MemoryKind::AcpiNvs,
        _ => MemoryKind::Reserved,
    };
    entry
        .phys_start
        .checked_add(size)
        .ok_or("firmware physical range overflow")?;
    if entry.phys_start % PAGE_SIZE != 0 {
        return Err("unaligned firmware memory descriptor");
    }
    if size != 0
        && (kind == MemoryKind::Free || kind == MemoryKind::Reclaim)
        && !firmware_write_back(entry)
    {
        return Err("allocatable firmware RAM does not support WB caching");
    }
    Ok(MemoryRegion {
        base: entry.phys_start,
        size,
        kind,
    })
}

fn firmware_write_back(entry: &MemoryDescriptor) -> bool {
    needs_direct_mapping(entry.ty) && entry.att.contains(MemoryAttribute::WRITE_BACK)
}

fn gop_geometry(info: &ModeInfo) -> Option<graphics::Framebuffer> {
    let rgb = match info.pixel_format() {
        PixelFormat::Rgb => true,
        PixelFormat::Bgr => false,
        // Bitmask has no universal 32-bit pixel size. Reject it explicitly.
        PixelFormat::Bitmask | PixelFormat::BltOnly => return None,
    };
    let (width, height) = info.resolution();
    graphics::Framebuffer::geometry(width, height, info.stride(), rgb)
}

fn current_framebuffer(gop: &mut GraphicsOutput) -> Option<graphics::Framebuffer> {
    let geometry = gop_geometry(&gop.current_mode_info())?;
    // frame_buffer() panics for BltOnly, so validate format before calling it.
    let mut buffer = gop.frame_buffer();
    geometry.with_aperture(buffer.as_mut_ptr() as u64, buffer.size() as u64)
}

fn select_framebuffer() -> graphics::Framebuffer {
    let selected = (|| {
        let handle = uefi::boot::get_handle_for_protocol::<GraphicsOutput>().ok()?;
        let mut gop = uefi::boot::open_protocol_exclusive::<GraphicsOutput>(handle).ok()?;
        let mut modes = alloc::vec::Vec::new();
        let mut allocation_failed = false;
        for mode in gop.modes() {
            if let Some(geometry) = gop_geometry(mode.info()) {
                if modes.try_reserve(1).is_err() {
                    allocation_failed = true;
                    break;
                }
                modes.push((geometry.console_mode_rank(), mode));
            }
        }
        if allocation_failed {
            return current_framebuffer(&mut gop);
        }
        modes.sort_unstable_by_key(|entry| entry.0);
        for (_, mode) in modes {
            // Try the next preferred mode if firmware rejects this one.
            if gop.set_mode(&mode).is_err() {
                continue;
            }
            if let Some(framebuffer) = current_framebuffer(&mut gop) {
                return Some(framebuffer);
            }
        }
        current_framebuffer(&mut gop)
    })();
    if selected.is_none() {
        uefi::system::with_stdout(|stdout| {
            let _ = writeln!(
                stdout,
                "[boot] No usable RGB/BGR framebuffer; serial console only"
            );
        });
    }
    selected.unwrap_or_default()
}

/// Fatal errors after ExitBootServices must not unwind, return to UEFI, use its
/// allocator, or wait forever for a serial port that may not exist.
/// Write a byte to COM1, bounding the transmit-ready wait.
///
/// The status poll used to be an unbounded `loop`. If the emulated UART
/// never reports THR-empty : which happens when the port has not finished
/// being reprogrammed after `ExitBootServices`, or when QEMU tears the
/// device down : the bootloader hangs here forever with no way to report it.
/// Dropping the byte after a bounded wait keeps the handoff moving.
unsafe fn write_com1_byte(byte: u8) {
    const LSR: u16 = 0x3F8 + 5;
    const THR: u16 = 0x3F8;
    const TX_READY: u8 = 0x20;
    const MAX_SPIN: usize = 50_000;

    for _ in 0..MAX_SPIN {
        let status: u8;
        core::arch::asm!("in al, dx", out("al") status, in("dx") LSR, options(nomem, nostack));
        if status & TX_READY != 0 {
            core::arch::asm!("out dx, al", in("al") byte, in("dx") THR, options(nomem, nostack));
            return;
        }
        core::hint::spin_loop();
    }
    // Best effort: emit anyway rather than lose the byte.
    core::arch::asm!("out dx, al", in("al") byte, in("dx") THR, options(nomem, nostack));
}

/// Write a whole slice to COM1.
unsafe fn write_com1(bytes: &[u8]) {
    for &b in bytes {
        write_com1_byte(b);
    }
}

fn halt_after_boot_services(reason: &str) -> ! {
    unsafe { core::arch::asm!("cli", options(nomem, nostack)) };
    // Debug port first: the firmware is gone but the 0xE9 hack still works
    // under QEMU and does not depend on the UART being responsive.
    let mut line = [0u8; 128];
    let prefix = b"[boot] FATAL: ";
    let mut n = 0usize;
    while n < prefix.len() && n < line.len() {
        line[n] = prefix[n];
        n += 1;
    }
    for &b in reason.as_bytes() {
        if n < line.len() - 2 {
            line[n] = b;
            n += 1;
        }
    }
    while n < line.len() - 2 {
        line[n] = b' ';
        n += 1;
    }
    line[n] = b'\r';
    line[n + 1] = b'\n';
    n += 2;
    for &b in &line[..n] {
        unsafe { core::arch::asm!("out 0xe9, al", in("al") b, options(nomem, nostack)) };
    }
    // Same message on COM1, with a bounded wait so a wedged UART cannot
    // hide the failure behind an infinite spin.
    let mut com = [0u8; 128];
    let mut m = 0usize;
    while m < n {
        com[m] = line[m];
        m += 1;
    }
    unsafe { write_com1(&com[..m]) };
    loop {
        unsafe { core::arch::asm!("hlt", options(nomem, nostack)) };
    }
}
