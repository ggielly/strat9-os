# Performance & Security Review — Architecture, HAL and IOMMU

Branch: `review/perf-sec-arch` (worktree `src/strat9-os/wt-arch`).
Scope: `workspace/kernel/src/arch/**`, `workspace/kernel/src/hal/**`,
`workspace/components/strate-iommu/**`. `Cargo.lock` untouched.
Context docs `docs/IOMMU-DESIGN.md` and `docs/riscv-port-implementation.md`
are absent from this HEAD; the copies at historical commits `62e40efb` and
`01de2cb4` were used for design intent.

## Module checklist (all reviewed)

| Area | Files | Result |
| --- | --- | --- |
| Arch common | `arch/mod.rs`, `facade.rs`, `facade_riscv.rs`, `xshim.rs`, `xshim_riscv_stub.rs` | facade RISC-V per-CPU/tss/syscall wired to real backend; fixed |
| Neutral IOMMU | `arch/iommu/mod.rs` | interface/discovery/fallback reviewed; no defect found |
| x86_64 core | `mod.rs`, `gdt.rs`, `tss.rs`, `idt.rs`, `syscall.rs`, `percpu.rs`, `smp.rs`, `tlb.rs`, `timer.rs`, `boot_timestamp.rs`, `cpuid.rs`, `pat.rs`, `io.rs`, `pic.rs`, `apic.rs`, `ioapic.rs`, `msi.rs`, `x2apic.rs`, `pci.rs`, `ring3_diag.rs`, `serial.rs`, `keyboard.rs`, `keyboard_layout.rs`, `mouse.rs`, `speaker.rs`, `vgabuf.rs` | fixed (see findings); `gdt/syscall/tlb/x2apic/pat/boot_timestamp/keyboard*/mouse` clean |
| x86_64 VGA | `vga/{mod,api,writer,types,font,canvas,cursor,fastfb,scrollback,status_line,console_mode,panic_screen,debug_overlay,boot_progress,log_queue}.rs` | fixed geometry/font/panic packing/blit hot path |
| x86_64 VT-d | `arch/x86_64/iommu.rs` | fixed page-table walk/ISOLATION/QI/context |
| HAL | `hal/mod.rs`, `hal/x86_64/mod.rs` | `current_cpu_id` fixed; text bounds residual |
| riscv64 core | `mod.rs`, `boot.rs`, `percpu.rs`, `trap.rs`, `paging.rs`, `sbi.rs`, `timer.rs`, `serial.rs`, `plic.rs`, `rtc.rs`, `pci.rs`, `virtio_mmio.rs`, `virtio_blk.rs`, `virtio_rng.rs` | fixed (see findings); `rtc` tests pass, no defect |
| strate-iommu | `Cargo.toml`, `src/main.rs`, `src/lib.rs` | restored lib target, bounded slices, tests added |

## Findings — Fixed

Severity; location; issue; status.

### Critical / High

1. **Critical** `workspace/kernel/src/arch/x86_64/iommu.rs:1050,1137` — `next_table`/`clear_leaf` treated large-page
   leaf entries as page-table pointers. Calling `map`/`unmap` with a different
   `MappingKind` than the existing leaf made the driver write zeros/fresh PTEs
   into device-controlled physical pages (arbitrary physical corruption). Now
   level-aware; superpage/table/type mismatches and duplicate leaves are
   rejected; mapping alignment/48-bit IOVA/52-bit phys/overflow validated.
2. **Critical** `workspace/kernel/src/arch/x86_64/iommu.rs:714,735,494` — QI
   descriptors omitted the global granularity bit (context/IOTLB
   invalidations were ignored), WAIT used bit 4 instead of SW bit 5, timeout
   was ignored, and the CM=0 fallback wrote 64-bit GCMD (clobbering/ignoring
   GSTS). Now global granularity set, WAIT bit 5, wait timeouts fail closed,
   register-based context/IOTLB invalidation uses CCMD and ECAP.IRO IOTLB
   registers; ECAP.SMTS (32-byte scalable QI format) rejected unsupported.
3. **Critical** `workspace/kernel/src/arch/x86_64/iommu.rs:305,981,1024` —
   domain-ID recycling reused the retired device's shadow table/context
   (cross-device isolation breach), context entry set reserved low bits 6:4
   and silently truncated/masked SLPTPTR/phys/IOVA, and invalid SBDF could
   index past the context table. Now validates SBDF/ranges, clears the old
   shadow on owner change, installs leaves before publishing context, emits
   only reserved-clean context bits.
4. **High** `workspace/kernel/src/arch/x86_64/msi.rs:50,218,368` — vector
   allocator returned `MSI_VECTOR_BASE` forever after exhaustion and never
   tracked use, so devices shared vectors; MSI-X wrote the table while the
   function could be enabled/unmasked, ignored BAR address overflow/alignment,
   and enable failure left state half-programmed. Replaced with a CAS
   bitmap (unique 0x40..0xCF, INTx fallback on exhaustion), masked disable
   around table writes, aligned/checked table offset, enable verify/rollback.
5. **High** `workspace/kernel/src/arch/x86_64/idt.rs:265,405` — raw timer/IPI
   naked entry reserved 48 bytes without aligning RSP; Ring-0 interrupts can
   arrive with RSP%16==8, violating SysV stack alignment on the Rust call.
   Saves frame pointer in RBX and aligns RSP before `call`, restoring the
   exact frame on the non-switch path.
6. **High** `workspace/kernel/src/arch/riscv64/trap.rs:109,208` — old
   `boot/trap64.S` U-mode entry touched user SP (could be attacker-selected
   kernel VA) before switching stacks, and clobbered user t0 (timer IRQ); the
   S-mode entry clobbered t3 on every trap. Added in-scope naked Rust entries
   using `sscratch`/PerCpu scratch to switch stacks while preserving all GPRs,
   fixed S-mode t3 restore, and routed both `stvec` targets to them.
7. **High** `workspace/kernel/src/arch/riscv64/sbi.rs:32,48` and
   `timer.rs:36` — SBI helper returned a1 as error (a0 holds SBI error) and
   used eid 1 instead of legacy set_timer eid 0, so timer programming always
   reported success without installing a timer. Fixed ABI decode, legacy
   fallback, propagate programming failures. Also advances past missed
   deadlines to avoid interrupt storms.
8. **High** `workspace/kernel/src/arch/riscv64/pci.rs:26,159` — ECAM config
   address used 0x1000 device stride and 0x100 function stride (correct:
   0x8000/0x1000), aliasing functions/BARs. Fixed strides and bounds masks.
9. **High** `workspace/kernel/src/arch/riscv64/boot.rs:240,411,692,971,1178`
   — DTB `reg` parsing saved the node's own `#address-cells` instead of the
   parent's when properties preceded `reg` (wrong PCI/PLIC/MMIO bases);
   `pci_base`/`plic_base` indexed depth arrays without depth bounds; 3-cell
   `read_cells` overflowed 64-bit values. Captured parent cells for all
   parsers, added depth/property guards, reject >64-bit cells.
10. **High** `workspace/kernel/src/arch/x86_64/pci.rs:470,803,539` — extended
    capability walk had no cycle bound, ECAM reads accepted offsets past the
    256-byte function window, and SR-IOV/ECAM register offsets were wrong
    (read the capability header instead of control; SR-IOV 64-bit fields read
    as 16-bit without shifts). Added bounded walk, offset checks, corrected
    PCIe extended-capability SR-IOV offsets/16-bit extraction.
11. **High** `workspace/kernel/src/arch/riscv64/plic.rs:95,143,198` — PLIC
    context/source used unchecked address arithmetic and unbounded context
    IDs; enable/claim could overflow MMIO offsets; registration published the
    handler before matching context. Bounded contexts/sources, checked offsets,
    context-before-handler publication with rollback, MMIO fences.
12. **High** `workspace/kernel/src/arch/riscv64/virtio_mmio.rs:471,511,138,183,545`
    — used-ring element IDs are device-controlled and were used unchecked to
    free descriptor chains (OOB write/infinite chain); device discovery
    accepted nodes smaller than config space; reset timeout ignored; legacy
    queue accepted non-page-aligned descriptor tables. Now validates IDs,
    bounds chain walk, checks node size/base, reset timeout, alignment.
13. **High** `workspace/kernel/src/arch/x86_64/vga/api.rs:222`,
    `writer.rs:430`, `panic_screen.rs:597` — bootloader framebuffer geometry
    was used for raw writes without pitch/format/overflow/capacity checks;
    panic RGB shifts could panic for malformed shifts; PSF parser trusted
    header sizes. Added geometry/format validation, bounded cell grid, packed
    shift guard, PSF header/bounds/caps validation.
14. **High** `workspace/kernel/src/arch/x86_64/serial.rs:148,410` — cmdline
    parser ignored the supplied `len` (OOB read on non-NUL-terminated
    buffer) and wrote through a `const` static (UB); truncation could split
    UTF-8. Now scans `len`-bounded, NUL-truncates, trims UTF-8 boundary,
    uses `UnsafeCell` with documented Sync invariant.
15. **High** `workspace/kernel/src/arch/x86_64/tss.rs:69,174,258` — IST stacks
    were byte-aligned (misaligned exception stack) and TSS access created
    `&mut TSS` aliasing concurrent raw reads; `ring3_diag` held `&TSS`.
    Aligned IST stacks, switched rsp0 readers/writers to raw volatile field
    accesses, ring3_diag uses `kernel_stack_for`.
16. **High** `workspace/kernel/src/arch/x86_64/percpu.rs:429`, `cpuid.rs:260` —
    `is_preemptible()` indexed PERCPU after task migration was possible and
    `stac`/`clac` took the global CPUID spinlock on every user copy. Added
    GS-relative single-instruction read and lock-free cached features.
17. **High** `workspace/components/strate-iommu/src/main.rs:188,214` — syscall
    returned counts indexed fixed 16-entry arrays without clamping (panic/DoS
    if count > buffer), and `[lib]` pointed at a missing file breaking every
    package build/test. Added clamping + pure `lib.rs` helpers/tests at
    `src/lib.rs:14,20`, corrected `[lib]` target.

### Medium

18. `arch/x86_64/ioapic.rs:171,270` — unbounded GSI redirection index and
    lapic vector/destination truncation; programming updated unmasked entry in
    two writes. Bounds-checked against `IOAPICVER` count, reject reserved
    vectors/oversized LAPIC IDs, mask-program-high-unmask sequence.
19. `arch/x86_64/apic.rs:128,331,411` — xAPIC IPI shifted APIC IDs >255
    (truncating to wrong CPU), pre-init ID fallback ignored CPUID 0x1F/0xB,
    xAPIC AP init did not ensure APIC enable. Fixed.
20. `arch/x86_64/smp.rs` — MADT disabled APs were still booted; array access
    now `.get`; skip `flags&1==0`.
21. `arch/x86_64/idt.rs:2123,1056,2073,984,926` — user `#SS` panicked the
    kernel; SWAPGS-window kills dropped kernel GS before `exit_current_task`;
    raw `[PF]` serial polling ran on every demand fault; `invalid_opcode`
    asm modified an input-only `al` operand. Fixed (user fault delivery,
    keep guard through diverging exit, budget-gated marker, inout al).
22. `arch/x86_64/timer.rs`, `pic.rs`, `speaker.rs` — PIT zero-frequency
    divide, PIC shift overflow for IRQ>=16, speaker zero tempo/div-by-zero,
    short duration arrays OOB, PIT chunk overshoot fixed.
23. `arch/x86_64/ring3_diag.rs:106,370` — validation accepted NX RIP /
    non-canonical/kernel addresses; raw TSS alias removed. Fixed.
24. `arch/x86_64/pci.rs:1108,1295` — `0xFF` IRQ line was coerced to IRQ0 for
    all non-listed devices; rescan appended ECAM regions forever. Fixed quirk
    fallback and cleared ECAM cache on rescan; MCFG region arithmetic checked.
25. `arch/x86_64/vga/writer.rs:1906,1991` — 24bpp direct blits called
    `draw_pixel` per pixel (re-locking/clipping/dirty merge each pixel);
    switched to `put_pixel_raw` + one dirty rect.
26. `arch/riscv64/paging.rs:142,161,697` — table walkers returned raw identity
    pointers instead of `table_ptr` (future non-zero HHDM), `map_ram` lacked
    base+size overflow check. Fixed; stale `drop(&mut)` removed.
27. `arch/riscv64/percpu.rs:44,54`, `facade_riscv.rs:63,159,244` — RISC-V
    facade per-CPU stub always returned CPU 0/1 and `syscall::set_kernel_rsp`
    / `tss::set_kernel_stack` were no-ops, so user traps always used the boot
    stack; wired to real sscratch PerCpu and added trap scratch offsets.
28. `arch/riscv64/mod.rs:344` — `restore_flags` wrote full `sstatus`,
    clobbering SPP/SPIE/FS/SUM; now restores only SIE. Serial base moved from
    `static mut` to atomic.
29. `arch/riscv64/virtio_rng.rs` — device response exceeding submitted buffer
    now resets and marks device broken (no queue reuse after overrun).
30. `hal/x86_64/mod.rs:57` — `current_cpu_id()` hardcoded 0; returns real
    per-CPU index (text start/end residual below).

### Low / hardening included

31. `msi.rs` MSI enable verify rollback; `pci.rs` SR-IOV read alignment helper;
    `vga/font.rs` caps glyph size/count; `tss.rs` raw volatile rsp0;
    `plic.rs` disabled/unregister bounds; `virtio_mmio.rs` queue alignment.
32. `strate-iommu` module had no host-testable code; new `lib.rs` tests cover
    clamping, truncation and empty-buffer writes.

## Unfixed / Residual Risk

- **RISC-V `workspace/kernel/src/boot/trap64.S`** still contains the old
  vulnerable U-entry/S-entry assembly, but `stvec` now points to the new
  in-scope naked entries in `arch/riscv64/trap.rs`; old symbols are dead.
  Boot/assembly owner should remove or align it. (Out of allowed scope.)
- **x86 SwapGS windows from non-arch callers**: external iret paths
  (`process/usertest.rs` etc.) rely on masking IRQs before `swapgs; iretq`.
  Most extern handlers still use `cs&3` rather than the MSR check; an IRQ in a
  swapgs window would fault and be classified by the PF/#GP handlers. Prefer
  `cli` before swapgs in callers or MSR check in rare handlers (hot-path cost).
- **VT-d**: interrupt remapping remains compile-time disabled (`IR_ACTIVATE`
  off) and IRTE extended format/IRTA endianness not hardware-validated.
  Scalable-mode (`ECAP.SMTS`) units are rejected (fail closed). Pass-through
  contexts remain for unmigrated devices by design. Domain teardown API in
  `hardware/iommu.rs` has no backend destroy hook: retired shadow/context
  tables leak (old shadow is wiped on ID reuse, so no cross-device access).
  Hardware/QEMU validation of activation, QI and register fallback not run.
- **RISC-V**: `virtio_blk`/`virtio_rng` cannot verify caller buffer physical
  contiguity (DMA uses caller-supplied slices; requires memory API); Sv39
  does not split existing huge leaves (returns error) and `unmap` does not
  free emptied intermediate tables; single-hart PLIC/SMP only; `sstc` relies
  on DTB ISA property; user fault kill path mirrors x86 (relies on scheduler
  retiring killed task). No RISC-V userspace/QEMU runtime test run.
- **x86 raw IRQ frames from Ring 0**: only 3 hardware words are pushed while
  `SyscallFrame` names 5 IRET fields; handlers only read valid fields guarded
  by `from_ring3`, but a Rust reference spans stack memory beyond the frame.
  x86 kernel target is soft-float (`-sse... +soft-float`), so no XMM save is
  needed in naked entries; changing target features would require saving XMM.
- **HAL** `kernel_text_start()/kernel_text_end()` are both hardcoded
  `0xFFFF_FFFF_8000_0000` and unused; should use linker symbols if wired.
- **VGA**: `api::_print` drops text when framebuffer exists but
  `kernel_fb_allowed()` is false (no serial fallback); software fallback paths
  remain uncached pixel loops intentionally.

## Verification (actual commands and exits)

```
CARGO_INCREMENTAL=0 cargo test --manifest-path workspace/components/strate-iommu/Cargo.toml --lib --target x86_64-unknown-linux-gnu
```
exit **0** — 3 passed, 0 failed.

```
CARGO_INCREMENTAL=0 cargo check --manifest-path workspace/components/strate-iommu/Cargo.toml --target x86_64-unknown-none
```
exit **0**.

```
CARGO_INCREMENTAL=0 cargo check --manifest-path workspace/kernel/Cargo.toml --target x86_64-unknown-none
```
exit **0**.

```
(cd workspace/kernel && CARGO_INCREMENTAL=0 cargo check -Zjson-target-spec \
  -Z build-std=core,alloc,compiler_builtins \
  -Z build-std-features=compiler-builtins-mem \
  --target ../../targets/riscv64-strat9.json)
```
exit **0**.

```
CARGO_INCREMENTAL=0 cargo build --manifest-path workspace/kernel/Cargo.toml --lib --target x86_64-unknown-none
(cd workspace/kernel && CARGO_INCREMENTAL=0 cargo build -Zjson-target-spec \
  -Z build-std=core,alloc,compiler_builtins -Z build-std-features=compiler-builtins-mem \
  --target ../../targets/riscv64-strat9.json --lib)
```
exits **0**, **0** (assembles naked/global asm entries).

```
CARGO_INCREMENTAL=0 cargo test --manifest-path workspace/kernel-l2-tests/Cargo.toml --test percpu_registry
CARGO_INCREMENTAL=0 cargo test --manifest-path workspace/kernel-lock-tests/Cargo.toml
```
exits **0**, **0** — 51 passed, 4 passed respectively.

Not run: QEMU/KVM boot/runtime tests for either architecture, VT-d activation
under `-device intel-iommu`, or RISC-V user-mode syscall/fault runtime tests.
