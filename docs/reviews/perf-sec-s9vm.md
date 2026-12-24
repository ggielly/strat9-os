# Performance & Security Review — s9vm virtualization subsystem

Branch: `review/perf-sec-s9vm` (not merged into `main`).
Scope: `workspace/kernel/src/s9vm/**`, `workspace/s9vm-tests/**`,
`workspace/guest/s9vm-guest/**`, `workspace/components/s9vm-console/**`,
`workspace/components/s9vm-vmm/**`.
`Cargo.lock` was not modified. All fixes are on the branch; no changes outside
the review scope except this report.

## Fixed findings

| Area / location | Severity | Finding and fix | Status |
| --- | --- | --- | --- |
| `emulate.rs:238-283` | High | EPT/NPT second-level walk checked only read permission, so emulation writes (`MemoryView::write`, physical writes, string `INS`) could bypass second-level write protection. Added permission-aware `walk_second_level_with_access(required)` and applied `EPT_WRITE` to write paths. Tests: `memory_view_enforces_ept_write_permission`, `string_ins_prevalidation_honours_ept_write_permission`. | Fixed |
| `emulate.rs:96,244,335` | High | Guest-physical addresses at/above 48 bits were accepted and non-canonical linear addresses were not rejected; EPT/guest table indexing could truncate or alias. Reject `gpa >= MAX_GPA` in every walk and validate canonical linear addresses. Tests: `second_level_walk_rejects_gpas_above_the_48_bit_limit`. | Fixed |
| `emulate.rs:441-465,604-621` | Medium | `linear_range_valid` / `gpa_range_valid` page-boundary checks were off by one and could validate a range extending past the last mapped page. Corrected the page-remaining comparison; boundary tests added in `s9vm_emulate.rs` and `s9vm_virtio.rs`. | Fixed |
| `emulate.rs:1236-1255` | High | String `INS` consumed port/device side effects (for example the `fw_cfg` cursor) before proving the complete destination transfer was writable. Prevalidate the full transfer with `linear_write_range_valid` before touching the port model; test confirms the cursor is unchanged on refusal. | Fixed |
| `emulate.rs:1078-1118` | Medium | AMD-V CR exits carry no VT-x GPR/direction qualification, so `MOV CR8` exits were reported to policy with qualification 0 instead of updating the local APIC TPR. Added `decode::decode_cr8` / `Cr8Access`, replay in `emulate::handle_cr_exit`, and a `vm.rs` ControlRegister fallback that routes unqualified exits through `Machine::handle`. Tests cover `mov cr8, rcx` and `mov rax, cr8`, including non-CR8 encodings. | Fixed |
| `emulate.rs:2110-2205` | Medium | Device MMIO offsets were masked with `0xFF`/`0xFFF`; an I/O APIC offset such as `0x100` aliased selector `0x00` (and other device pages masked lanes). Removed truncating masks; keep offsets page-relative and dword-lane aligned (`word_offset = offset & !3`). Test: `ioapic_page_offsets_beyond_the_register_window_do_not_alias`, `apic_page_byte_read_extracts_the_containing_dword_lane`. | Fixed |
| `emulate.rs:1733` | Medium | x2APIC `RDMSR` debug assertion required `msr >= x2apic::TPR` although valid x2APIC ID `0x802` is below TPR `0x808`; debug builds could panic on a valid guest read. Assert the full x2APIC window instead. Test: `rdmsr_reads_the_x2apic_id_below_the_tpr_msr`. | Fixed |
| `decode.rs:536-573` | Medium | The `0x81` CMP immediate form did not correctly read/sign-extend REX.W `imm32`, and `0x83` sign-extension/length handling was wrong for 8/16/32/64-bit destinations, corrupting decoded RIP and operands. Tests: `decodes_cmp_qword_memory_immediate_with_a_sign_extended_imm32`, `decodes_cmp_qword_memory_imm8_sign_extended`. | Fixed |
| `virtio.rs:320-329` | Medium | The default `QueueMemory::gpa_range_valid` boundary probe used an off-by-one end check, accepting a range one byte past the page. Corrected and added `gpa_range_valid_accepts_a_range_ending_on_a_page_boundary`. | Fixed |
| `vm.rs:342-357` | Medium | `WorldMemory::map` allocated/planned the mapping before enforcing the guest quota, allowing a huge request to build a huge plan before refusal. Switched to `GuestMap::reserve_with_plan` before planning (`reserve_with_plan` is covered by existing `s9vm_mmu` quota tests). | Fixed |
| `vm.rs:526-535` | Medium | `range_mapped` computed the end and scanned mappings before rejecting `end > MAX_GPA`. Check the end bound first. | Fixed |
| `vm.rs:3540-3560` | Medium | The IOMMU fast map path inserted entries without enforcing `MAX_ENTRIES_PER_DOMAIN`, allowing quota bypass/unbounded growth. Added the quota check before mutation. | Fixed |
| `vm.rs:2160-2210` | Medium | Network output buffering evicted only one frame when full, so a large accepted frame (or a full queue) could exceed `MAX_NETWORK_OUTPUT_BYTES`; `bytes + frame.len()` also used unchecked addition. Reject frames above the byte cap, evict until both caps hold, and use saturating accounting. | Fixed |
| `vm.rs:1942,2077-2118`; `system.rs:53-73` | High | CR8 and TPR values were confused: VM entry passed the full TPR byte to `set_virtual_cr8` (which rejects values above `0xF`), and CR8 writes wrote the raw CR8 nibble as a TPR byte without shifting to bits 7:4. Added `tpr_to_cr8`/`cr8_to_tpr`, applied them in VM entry/exit paths, and added `cr8_and_tpr_convert_through_the_priority_nibble`. | Fixed |
| `timing.rs:352-390,560-587`; `vm.rs:2313-2315` | Medium | Per-run timing slices were merged with slot-index `ExitRateMeter::merge`, so world exit-rate windows never aged and different runs overlapped in one slot. Kept existing `merge` semantics for callers/tests, added private `add_batch` and `WorldTiming::merge_slice`, and advance the window once per run slice. Test: `merge_slice_charges_the_current_window_slot_and_ages`. | Fixed |
| `virtio_net.rs:277-295` | Medium | Draining network frames left the flat output buffer populated (and draining flat output left frame state), retaining/duplicating stale data. Both drain paths now clear both views. Test: `draining_frames_releases_the_flat_output_buffer`. | Fixed |
| `msr.rs:162,566` | Medium | `PAT_RESERVED` marked only bit 3 of each PAT byte (`0x0808...`) instead of bits 7:3 (`0xF8F8...`), so reserved `IA32_PAT` bits 4-7 were accepted. Corrected the mask; expanded `s9vm_msr.rs` reserved-bit test. | Fixed |
| `bootinfo.rs:187-191` | Medium | Public `memory_count`/`device_count` fields were clamped in `encode`, but debug assertions panicked on a hand-built out-of-range value despite the documented non-panicking contract. Removed the contradictory assertions and added `hand_built_counts_are_clamped_without_panicking`. | Fixed |
| `zeropage.rs:495-502` | Medium | Command-line overlap check excluded the terminating NUL; a command line ending exactly at the zero page could place its NUL inside the page. Check `len + 1` bytes. Test added in `s9vm_zeropage.rs`. | Fixed |
| `svm_state.rs:320-327`; `svm_vcpu.rs:767-773` | Medium | AMD-V `set_guest_rip`/`advance_rip` advanced RIP without clearing the VMCB STI/MOV-SS interrupt shadow (the VT-x path clears it), which could suppress interrupt delivery after host-replayed exits. Added `svm_state::clear_interrupt_shadow`, call it on RIP advance, clear cached interruptibility, and added `clearing_the_interrupt_shadow_clears_the_guest_state`. | Fixed |
| `pci.rs:923-966` | Medium | Standalone virtio-PCI common-config status writer accepted unknown bits, `NEEDS_RESET` as a driver write, and `FEATURES_OK` with a feature request missing `VIRTIO_F_VERSION_1`, unlike `virtio::apply_status`. Added validation consistent with the shared transport; test `device_status_applies_feature_and_status_validation`. (This model is not wired into `Devices` by default; fix keeps the public model coherent.) | Fixed |
| `cpuid.rs:673-690` | Medium | Topology core-level `EBX` was sourced from `logical_processors()` clamped to the 8-bit `CPUID.1:EBX[23:16]` field, truncating packages above 255 logical CPUs; SMT level also wrapped at 65536. Use bounded 16-bit values for topology leaves; test `topology_core_count_is_not_clamped_to_the_leaf1_byte`. | Fixed |

## Residual / unfixed risks

- **AMD-V hardware validation**: CR8 instruction-byte replay is host-tested in
  `emulate`/`decode`, but the end-to-end SVM path (`svm_exit::translate` with
  hardware exit records) was not run on a guest. `svm_exit::translate` still
  leaves CR exit qualification unset by design; verify with a nested-AMD-V KVM
  boot.
- **SVM CR0/CR4 write interception**: `svm_state::configure_base_controls`
  intercepts only CR8 reads/writes; `BASE_INTERCEPT3` has no CR0/CR4 bits.
  Native CR0/CR4 changes remain guest-owned (NPT still isolates host memory),
  but policy-visible control-register exits are VT-x-only. Medium architectural
  parity; needs hardware/policy decision.
- **`cpuid::PHYSICAL_ADDRESS_BITS = 36`** versus the 48-bit GPA/EPT/NPT model
  (`memmap::MAX_GPA`, `mmu::MAX_GPA`). Guests are told 36-bit physical
  addresses; this is conservative and preserves existing policy/guest layout,
  but is a residual capability mismatch.
- **Virtio queue programming edge cases**: queue address writes while a queue
  is already ready do not rebuild a cached `SplitQueue` view until
  `QUEUE_READY` is rewritten/reset; `virtio_blk` accepts `QUEUE_SEL=1` even
  though it implements one queue. Low; spec normally forbids re-programming
  ready queues.
- **DMA/emulation host trust**: `dosboot::WorldMemory::read_physical` /
  `write_physical` validate checked addition but trust HPAs produced by the
  EPT walk (direct map). `dosboot` guest-physical reads translate/lock per
  page, a performance hotspot in firmware boot, not a correctness/security
  break.
- **Console control framing**: `s9vm-console::write_all` can split a short
  `pause`/`resume` command across writes on `EAGAIN`; a framing/reassembly
  protocol would remove ambiguity (Low).
- **QEMU/KVM boot test**: the full ISO/s9vm KVM selftest was not run (requires
  building the release ISO/guest images and booting a nested-VT-x guest). Guest
  host tests, including `s9vm_regression_kvm_harness` script assertions, passed
  in the host suite; actual KVM boot remains unverified.
- **Performance residuals**: `virtio::SplitQueue::chain_budgeted` allocates a
  `Vec<Descriptor>` per processed request; `s9vm-vmm`/`s9vm-guest` are
  demo/bare-metal images, reviewed with no high/medium host memory-safety
  issue found.

## Module checklist

All 62 kernel `workspace/kernel/src/s9vm` modules were reviewed:

- Core/VM control: `backend.rs`, `control.rs`, `caps.rs`, `launch.rs`,
  `machine.rs`, `mod.rs`, `vm.rs`, `guest.rs`, `guestcode.rs`,
  `guestprog.rs`, `guestpt.rs`, `mmu.rs`, `memmap.rs`, `iommu.rs`, `dma.rs`.
- CPU/exception/state: `vcpu.rs`, `svm.rs`, `svm_vcpu.rs`, `svm_state.rs`,
  `svm_vmcb.rs`, `svm_caps.rs`, `svm_exit.rs`, `fpu.rs`, `msr.rs`,
  `cpuid.rs`, `decode.rs`, `exit.rs`, `exitqueue.rs`, `timing.rs`, `tsc.rs`,
  `smp.rs`.
- Devices/emulation: `emulate.rs`, `acpi.rs`, `apic.rs`, `pic.rs`,
  `ioapic.rs`, `hpet.rs`, `pit.rs`, `rtc.rs`, `uart.rs`, `vga.rs`,
  `keyboard.rs`, `keyfeed.rs`, `fdc.rs`, `fwcfg.rs`, `pci.rs`.
- Firmware/boot/platform: `bios.rs`, `biosrom.rs`, `bootinfo.rs`,
  `bootparams.rs`, `bzimage.rs`, `dosboot.rs`, `firmware.rs`, `image.rs`,
  `linuxboot.rs`, `system.rs`, `zeropage.rs`.
- Virtio: `virtio.rs`, `virtio_blk.rs`, `virtio_console.rs`, `virtio_net.rs`.
- Self-test/identity: `selftest.rs`.

Host test sources reviewed: `s9vm_abi.rs`, `s9vm_acpi_guest.rs`,
`s9vm_acpi.rs`, `s9vm_apic.rs`, `s9vm_biosrom.rs`, `s9vm_bios.rs`,
`s9vm_bios_stub_exec.rs`, `s9vm_bootinfo.rs`, `s9vm_bootparams.rs`,
`s9vm_bzimage.rs`, `s9vm_caps.rs`, `s9vm_control.rs`, `s9vm_cpuid.rs`,
`s9vm_decode.rs`, `s9vm_dma.rs`, `s9vm_emulate.rs`, `s9vm_exitqueue.rs`,
`s9vm_exit.rs`, `s9vm_fdc.rs`, `s9vm_firmware.rs`, `s9vm_fwcfg.rs`,
`s9vm_guestcode.rs`, `s9vm_guestprog.rs`, `s9vm_guestpt.rs`, `s9vm_guest.rs`,
`s9vm_guest_virtio_contract.rs`, `s9vm_hello_image.rs`, `s9vm_hpet.rs`,
`s9vm_image.rs`, `s9vm_iommu.rs`, `s9vm_isa.rs`, `s9vm_keyfeed.rs`,
`s9vm_linuxboot.rs`, `s9vm_memmap.rs`, `s9vm_mmu.rs`, `s9vm_msr.rs`,
`s9vm_npt.rs`, `s9vm_pci.rs`, `s9vm_pic_ioapic.rs`, `s9vm_pit.rs`,
`s9vm_regression_kvm_harness.rs`, `s9vm_rtc.rs`, `s9vm_screendiff.rs`,
`s9vm_smp_exhaustive.rs`, `s9vm_smp.rs`, `s9vm_svm_exit.rs`, `s9vm_svm.rs`,
`s9vm_svm_state.rs`, `s9vm_system.rs`, `s9vm_timing.rs`, `s9vm_tsc.rs`,
`s9vm_uart.rs`, `s9vm_virtio_blk.rs`, `s9vm_virtio_console.rs`,
`s9vm_virtio_net.rs`, `s9vm_virtio.rs`, `s9vm_zeropage.rs`,
`workspace/s9vm-tests/tests/kernel/mod.rs`, `workspace/s9vm-tests/src/lib.rs`,
`workspace/s9vm-tests/Cargo.toml`.

Guest and user components reviewed: `workspace/guest/s9vm-guest/src/main.rs`
(and manifest), `workspace/components/s9vm-console/src/main.rs` (and manifest),
`workspace/components/s9vm-vmm/src/main.rs` (and manifest). No high/medium host
memory-safety defect was identified in these images; console partial-write
framing remains Low (see residuals).

## Verification

All code checks ran with `CARGO_TARGET_DIR=/tmp/opencode/s9vm-review-target`
because the workspace root filesystem was nearly full; `Cargo.lock` was not
touched.

- `CARGO_TARGET_DIR=/tmp/opencode/s9vm-review-target cargo test --manifest-path workspace/s9vm-tests/Cargo.toml --target x86_64-unknown-linux-gnu --all-targets --all-features`
  → **exit 0**; **1472 passed, 0 failed** (final tree).
- `CARGO_TARGET_DIR=/tmp/opencode/s9vm-review-target cargo check --manifest-path workspace/kernel/Cargo.toml --target x86_64-unknown-none`
  → **exit 0** (0 errors; existing warnings only).
- `CARGO_TARGET_DIR=/tmp/opencode/s9vm-review-target cargo check --manifest-path workspace/guest/s9vm-guest/Cargo.toml --target x86_64-unknown-none`
  → **exit 0**.
- `cd workspace/components && CARGO_TARGET_DIR=/tmp/opencode/s9vm-review-target cargo check -p s9vm-console -p s9vm-vmm --target x86_64-unknown-none`
  → **exit 0**.
- Focused regression runs during the review all exited **0**:
  `s9vm_decode`, `s9vm_emulate`, `s9vm_bootinfo`, `s9vm_svm_state`,
  `s9vm_pci`, `s9vm_cpuid`, `s9vm_timing`, `s9vm_system`,
  `s9vm_virtio_net`, `s9vm_msr`, `s9vm_zeropage`.
- QEMU/KVM focused boot run: **not run** (see residual risk above).
