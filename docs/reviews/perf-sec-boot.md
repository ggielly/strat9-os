# Boot chain / boot-ELF ABI performance and security review

Branch: `review/perf-sec-boot` (worktree `/home/etc/src/strat9-os/wt-boot`)
Scope: `workspace/bootloader/**`, `workspace/bootloader-tests/**`,
`workspace/abi/**`, `workspace/elf-core/**`, `workspace/kernel/src/boot/**`,
`workspace/kernel/src/kaslr.rs`.

## Method

Read every scoped source file and both the existing test suites and the
verbatim-source host mirrors. Verified findings against the current code and
added host regression tests to `bootloader-tests` where the module is pure or
can be compiled against small shims (including new `fat32`, `env`, `kaslr`,
`boot_entry`, `kernel_modules`, `toml` and `virtio_blk` harnesses). No
`Cargo.lock` or Cargo.toml changes were made.

## Fixed findings

| Sev | File:line | Finding | Status |
| --- | --- | --- | --- |
| High | `workspace/bootloader/src/memory_map.rs:131-174` | `MemoryMapBuilder` accepted overlapping firmware descriptors and unaligned descriptor extents; overlapping descriptors could emit duplicate pages into the kernel buddy allocator. Added alignment and overlap rejection in `push`/`emit` while preserving unsorted disjoint descriptors. Tests: `memory_map_builder_rejects_overlapping_descriptors`, `..._rejects_unaligned_descriptors`, `..._allows_unsorted_disjoint_descriptors`. | Fixed |
| High | `workspace/kernel/src/kaslr.rs:62-115,128-152` | KASLR offsets were derived from `rdtsc` only (predictable/correlated, contrary to the doc), and the drawn offsets were printed over serial. Also per-process stack/PIE jitter copied one repeated entropy extractor block. Switched offset derivation to `entropy::fill_random` 16-byte seed, removed offset logging, and mixed a sequence counter + time into jitter draws. Test: `bootloader-tests/tests/kaslr.rs`. | Fixed |
| High | `workspace/abi/src/boot.rs:183-242` | `KernelArgs::cmdline_bytes` was a safe fn forming a slice from unchecked pointer/length (overflow/oversized length UB); `memory_regions()` validated only extent/count, not per-entry alignment, size, overflow or kind. Added `checked_handoff_range` guard for cmdline (invalid extents yield empty) and per-entry validation. Tests: `abi/tests/boot_abi.rs`. | Fixed (numeric extent) |
| Medium | `workspace/kernel/src/boot/dtb_boot.rs:48-66,96-101,222-226`, `workspace/kernel/src/boot/entry.rs:32-63` | `kmain` consumed `cmdline_ptr` before rejecting an unsupported boot ABI version; `kernel_elf_bytes` built a raw slice from unchecked size/canonical extent; early COM1 output polled forever. Added shared `validate_abi_version` + `kernel_elf_window`, version check before cmdline, and bounded UART polling. Tests: `bootloader-tests/tests/boot_entry.rs`. | Fixed |
| Medium | `workspace/bootloader/src/page_tables.rs:370-383` | `build_page_tables`/`create_page_tables` checked arena overlap against kernel/loader/env/guards but not the framebuffer aperture; main checked only after tables were written. Added framebuffer range to overlap validation. Test: `build_page_tables_rejects_framebuffer_overlap`. | Fixed |
| Medium | `workspace/bootloader/src/main.rs:334-363,395-509`, `workspace/bootloader/src/env.rs:24-80` | User `strat9.cfg` could fill the 4096-byte environment and silently drop mandatory loader keys (`loader.paging=wx-uc-v1` prevents UEFI identity-code retirement; `acpi.rsdp`, `fb.*`, `kernel.entry` also dropped). `env_write` could clamp mid-line/UTF-8, and `strat9.cfg` used one `read()` despite UEFI short reads. Added bounded complete-line env builder, loader defaults pre-built and reserved before user config, and a short-read loop. Tests: `bootloader-tests/tests/env.rs`. | Fixed (UEFI compile only) |
| Medium | `workspace/kernel/src/boot/toml.rs:179-196,355-362` | `strip_comment` ignored backslash escapes, so `\"` toggled quote state and a following `#` truncated a valid config line. Added escape-aware scanning and test. Test: `bootloader-tests/tests/toml.rs`. | Fixed |
| Medium | `workspace/elf-core/src/lib.rs:397-413` | `Header::section_header` used unchecked `offset + SECTION_HEADER_SIZE`; a constructed/mutated `Header` with `e_shoff` near `usize::MAX` could overflow/panic. Replaced with checked arithmetic. Test: `elf-core/tests/parse.rs::overflowing_section_offsets_are_rejected_without_panicking`. | Fixed |
| High | `workspace/kernel/src/boot/virtio_blk.rs:140-153,231-285` | Bounce buffer status byte was placed at offset `data_len` instead of `sizeof(header)+data_len`, overlapping the last 16 bytes of every data block; buffer length was not bounded to one frame. Extracted `bounce_layout` and placed status after data with a 4096-byte bound. Test: `bootloader-tests/tests/virtio_blk.rs`. | Fixed (layout; device I/O compile only) |
| Medium | `workspace/kernel/src/boot/fat32_loader.rs:103-138,160-178,444-570,590-690,827-835,1010-1035` | FAT32 loader issues: 4 KiB block devices read the wrong LBA and >4 KiB blocks panicked a fixed 4096 stack buffer; `is_valid_elf` checked len<16 then read bytes 16..18; BPB arithmetic could overflow; LFN names were reconstructed with reversed chunks and long names truncated to 12 chars in path/module lookup; chain reserves/extoptions and LBA arithmetic were unchecked. Fixed all; tests in `bootloader-tests/tests/fat32.rs` (mock FAT32 image, 4 KiB device, malformed BPB, 17-byte ELF, long names/load_all_modules). | Fixed |
| Medium | `workspace/kernel/src/boot/modules.rs:63-94` | Kernel-side initfs validation rejected duplicates/ranges but not overlapping physical module payloads. Added overlap rejection (zero-length files remain valid). Test: `bootloader-tests/tests/kernel_modules.rs`. | Fixed |

## Unfixed / residual findings

| Sev | File:line | Finding | Status |
| --- | --- | --- | --- |
| High (latent, unreachable) | `workspace/kernel/src/boot/fdt.rs:74-176,183-330,389-556,567-670` | Legacy custom FDT parser trusts raw pointers: header `totalsize` is never validated, offset/length addition can overflow, `read_cstring` scans up to 512 bytes without a known total size, and EFI systab parsing trusts entry count/pointers. No caller exists; x86 uses UEFI and RISC-V uses the bounded `arch/riscv64/boot.rs` parser. Should be deleted or replaced by the bounded parser before wiring. | Unfixed (dead path) |
| Medium | `workspace/kernel/src/kaslr.rs` helper vs `workspace/kernel/src/process/elf.rs` (out of scope) | `draw_pie_jitter`/`pie_base_with_jitter` are still not called by `process/elf.rs` (`pie_base()` only), so fresh PIE processes share the boot PIE base despite the helper docs. Fixing requires editing the out-of-scope caller. | Unfixed |
| Medium | `workspace/kernel/src/entropy.rs` (out of scope) | Entropy pool seeding still falls back to `rdtsc` only (`seed_from_rdrand` does not call RDRAND) and `extract_block` repeats the same block per `fill_random` call. KASLR now consumes the pool as documented, but real entropy quality remains bounded by this out-of-scope module. | Unfixed residual |
| Medium | `workspace/abi/src/boot.rs:228-241` | Numeric bounds are now validated, but `KernelArgs::cmdline_bytes()` remains a safe fn dereferencing a raw pointer; a structurally valid but unreadable handoff address still violates the API contract. Full soundness needs an `unsafe` API or copying validated bytes, requiring out-of-scope callers. | Unfixed residual |
| Low | `workspace/kernel/src/boot/cmdline.rs:57-67` | `copy_to_user` holds `BOOT_CMDLINE` spinlock across user-copy validation/locking; a fault path could interact with the lock. | Unfixed |
| Low | `workspace/kernel/src/kaslr.rs:100-193` | `debug_assert!` only guards uninitialized access; release builds return unrandomized bases if init ordering regresses. | Unfixed |
| Low | `workspace/kernel/src/boot/panic.rs:230-255` | RISC-V backtrace reads `fp - 16` after validating only `fp - 8`, with underflow/incomplete-range checking. | Unfixed |
| Low | `workspace/bootloader/asm/**` | Legacy BIOS stage1/stage2 loader is explicitly documented broken/legacy and not on the active UEFI boot path; contains unchecked fixed-address copies. | Unfixed (legacy) |
| Low | `workspace/kernel/src/boot/virtio_blk.rs:329-475` | Hard-coded x86 MMIO address, leaked vring allocation and minimal feature negotiation remain (Phase 4 inactive). | Unfixed (inactive) |

## Module checklist

- `workspace/bootloader/src/main.rs`: env dominance/short reads fixed; UEFI boot flow reviewed; runtime not executable in host tests.
- `workspace/bootloader/src/memory_map.rs`: overlap/alignment/overflow/reservation split reviewed; fixed.
- `workspace/bootloader/src/memory.rs`: BootMemory ownership, limits, drop/free reverse order reviewed; no finding.
- `workspace/bootloader/src/boot_plan.rs`: direct-map limit/rounding/coverage reviewed; no finding.
- `workspace/bootloader/src/page_tables.rs`: canonical windows, W^X/NX, huge/split pages, guards, cache attributes, arena overlap reviewed; framebuffer fix.
- `workspace/bootloader/src/paging.rs`: context switch CR0/CR4/EFER/CR3/stack/args asm reviewed; no new finding.
- `workspace/bootloader/src/elf.rs`: ELF64 policy, segment layout, entry validation, load_into prechecks/zeroing reviewed; no new finding.
- `workspace/bootloader/src/modules.rs`, `module_name.rs`: path/name validation, duplicate/count/size/read loops reviewed; no new finding.
- `workspace/bootloader/src/graphics.rs`: geometry/stride/resolution/aperture bounds reviewed; no new finding.
- `workspace/bootloader/src/cpu.rs`: CPUID prerequisites, LA57/CET rejection, PAT selectors, TSC calibration bounds reviewed; no new finding.
- `workspace/bootloader/src/env.rs`: new bounded env helper tested.
- `workspace/bootloader/asm/**`: legacy BIOS path read; documented legacy, no active-path fix.
- `workspace/abi/src/boot.rs` + `lib.rs`: handoff layout/version, table sizes/guard bytes, cmdline/memory validation reviewed/fixed.
- `workspace/abi/src/{data,errno,flag,iommu,ip,ipc,ipc_codec,ipc_payload,ipc_v2,net,syscall,vmm}.rs`: reviewed layout/version constants and existing host tests; all tests pass, no boot/ELF ABI finding.
- `workspace/elf-core/src/lib.rs`, `src/build.rs`: ELF header/program/section/symbol/writer bounds reviewed; section header arithmetic fixed.
- `workspace/kernel/src/boot/{mod,assembly,entry,block_device,cmdline,config,logger,modules,panic,symbols,toml}.rs`: reviewed; entry/modules/toml fixed; remaining low residual noted.
- `workspace/kernel/src/boot/{dtb_boot,fdt,fat32_loader,virtio_blk}.rs`: reviewed; dtb_boot/fat32/virtio fixed; fdt dead unsafe parser reported unfixed.
- `workspace/kernel/src/boot/*.S` stubs: boot64/switch/trap reviewed; no new finding.
- `workspace/kernel/src/kaslr.rs`: entropy/alignment/leak/per-process jitter reviewed/fixed; residual listed.
- `workspace/bootloader-tests/**`: added/updated host regression tests; all pass.

## Checks run

| Command | Exit | Result |
| --- | --- | --- |
| `cargo test --manifest-path workspace/bootloader-tests/Cargo.toml --all-targets --all-features` | 0 | 467 tests passed (`boot_entry` 2, `cpu` 85, `env` 3, `exhaustive` 242, `fat32` 5, `graphics` 111, `kaslr` 1, `kernel_modules` 4, `toml` 13, `virtio_blk` 1) |
| `cargo test --target x86_64-unknown-linux-gnu --all-targets --all-features -p strat9-abi -p strat9-elf-core` | 0 | ABI 146 + elf-core 11 passed |
| `cargo check --target x86_64-unknown-uefi -p strat9-bootloader` | 0 | bootloader UEFI target compiles |
| `cargo check -p strat9-kernel --target x86_64-unknown-none` | 0 | kernel compiles (warnings pre-existing) |
| `cargo test --target x86_64-unknown-linux-gnu --all-targets --all-features` in `workspace/kernel-lock-tests` | 0 | 4 rwlock tests passed |
| `cargo test --target x86_64-unknown-linux-gnu --test boot_memory --test boot_transition --test boot_initfs --test boot_handoff --test boot_graphics` in `workspace/kernel-l2-tests` | 101 | **Pre-existing unrelated blocker:** `workspace/components/syscall/src/arch/x86_64.rs` lacks `syscall0..6`, so `strat9-syscall` fails to compile before tests; untouched by this branch. Diagnostic-only rerun with temporary reverted stubs in that out-of-scope file exited 0 (`boot_graphics` 10, `boot_handoff` 11, `boot_initfs` 9, `boot_memory` 23, `boot_transition` 9); file restored, tree clean. |

No QEMU/UEFI runtime boot or actual hardware execution was performed; bootloader
main/env/UEFI paths and virtio device I/O are compile-checked or layout-tested
only.
