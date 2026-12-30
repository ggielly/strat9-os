# AGENTS.md — s9vm phase 0

Before any s9vm work: read `CLAUDE.md` if present (root and `strat9-os/`), then
`docs/virtualisation/PHASE0-BOOT-BIOS-UEFI.md` in full. That plan is the
**authoritative phase-0 specification**; where this file and the plan differ,
the plan wins.

## Firmware decision (frozen)

- Legacy BIOS: **SeaBIOS 1.17.0** only.
- UEFI: **OVMF** (`OvmfPkgX64`, 4 MiB, no SMM, no Secure Boot) only.
- Never use Bochs BIOS, coreboot, LinuxBoot, VMware firmware, VMware EFI or DUET.
- Record origin, options and SHA-256 in `assets/firmware/README.md`; never commit ISO images.

## ESXi reverse inspiration rule

- Reimplement **behaviour** from public specs only: Intel SDM, AMD APM, SeaBIOS,
  OVMF, KVM.
- Never paste bytes, decompiled pseudocode or line-by-line translations of ESXi
  into the sources; no GPL contamination from proprietary Broadcom code.
- ESX addresses are allowed only as design comments and test oracles.
- Never use the VMware backdoor/hypercall or the VMware CPUID vendor.
- Facts imposed by hardware (VMCS field encodings, exit reasons, MSR numbers) are fine.
- Plan §0.2 lists the VMCS exit-field offsets that are authoritative (SDM values, `control.rs`).

## Kernel constraints

- `#![no_std]`; `// SAFETY:` comment on every `unsafe` block.
- Use `crate::sync` types; `#[repr(C)]` on every ABI type.
- No blocking I/O and no unbounded allocation in `run_vcpu` (runs with IRQs masked and
  preemption disabled).
- Lock order: `WORLDS` → `runtime` → `apic`. Never hold `WORLDS` during a copy or I/O.
- Guest data is hostile: validate lengths, GPAs, indices, virtio chains, PRDT.
- ABI is append-only; reserved fields must be rejected when non-zero; unexpected sizes rejected.
- No trait with a single implementation. Never turn `Devices` into `Vec<Box<dyn Device>>`.
- Pure modules compiled by `#[path]` in `workspace/s9vm-tests` must get their tests there.
- Keep comments minimal; comment only the why code cannot show.

## CPUID contract

Every feature advertised by CPUID must have an exit/emulation handler, or it must not be
advertised. x2APIC, TSC-deadline, RDTSCP, PSE/PGE/MTRR/MC are advertised so they must be
emulated (plan §L0.3, V15).

## Lot workflow

- Lots run in order: **L0 → L1 → L2 → L3 → L4 → L5 → L6 → L7 → L8**.
- One lot = one branch, its commits, its tests/barrier. Never start a lot until the previous
  lot's barrier is green.
- `MachineProfile::Direct` must stay unchanged except for L0 fixes.
- Follow the barrier listed at the end of each lot in plan §5.
- QEMU gate: `tools/scripts/qemu-s9vm.py` uses KVM + nested VT-x when available;
  `--accel tcg` only proves boot, never VMX selftests. QEMU detection, Windows
  install and OVMF lookup are shared with `tools/scripts/run-gui-qemu.py`
  (`find_qemu`, `ensure_qemu`, `find_firmware`); never duplicate them.

## Validation (from repo root)

```sh
cargo make test-s9vm
cargo make test-s9vm-kvm
cargo make clippy
cargo make kernel
cargo make s9vm-iso
python3 -B -m unittest discover -s tools/scripts/tests -p 'test_*.py'
```

All must be green at a lot barrier; tooling/spec regressions use the unittest suite.

## ABI

- Phase-0 additions: syscalls **605** `SYS_VMM_CONFIGURE` and **606** `SYS_VMM_ATTACH_DISK`,
  ABI **v7 → v8** (`VmmMachineConfig` 64 bytes, `VmmDiskAttach` 40 bytes, plan §4).
- Update `docs-site/src/abi-changelog.md` for every ABI change.
- Reject any unknown/non-zero reserved field and any unexpected struct size.
- 607–609 are reserved for the graphics phase.

## Where to look in the plan

- Blockers **B1–B34** and their lot assignments: §1.2.
- Open questions **V1–V20**: §6 (check before coding the lot they block).
- Risks and mitigations: §7.
- Target OS ladder and per-lot deliverables: §0.4 and §5.
- Validation details and phase-0 exit criteria: §8.
- Questions for the maintainer **Q1–Q6**: §9.
