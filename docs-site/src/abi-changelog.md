# ABI Changelog

This page tracks ABI evolution for `strat9-abi`.

## Versioning policy

- **Major** (`ABI_VERSION_MAJOR`) changes only for incompatible wire/layout changes.
- **Minor** (`ABI_VERSION_MINOR`) changes for backward-compatible additions.
- **No silent renumbering** of existing syscall IDs.
- **`repr(C)` and explicit size checks** are mandatory for exported ABI structs.

<!-- AUTO-ABI-CHANGELOG:START -->

## Current version

- `ABI_VERSION_MAJOR = 0`
- `ABI_VERSION_MINOR = 1`
- Packed: `0.1`

See:

- [crate root constants](./api/strat9_abi/index.html)
- [syscall numbers](./api/strat9_abi/syscall/index.html)
- [ABI data structs](./api/strat9_abi/data/index.html)

## Recent ABI updates (auto-generated)

- 2026-10-29 [`49de6af`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/49de6af8fb459c3dbdacd45b8476041221e82fe2) Refactor silo memory management and enhance syscall functionality
- 2026-09-26 [`f7818ad`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/f7818ad4c8936d2fefdc4cf1cce19932ffc0119d) Merge canonical GitLab main with RISC-V integration
- 2026-09-26 [`4e45f2d`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/4e45f2d1c3ae872d0631c8342baf2e00312059cd) Fix merge integration for RISC-V backend
- 2026-09-26 [`bb2df28`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/bb2df28041b624236e15c6fce6bebe9ed12c991d) Merge branch feat/hal-arch-facade into main
- 2026-09-25 [`18818c4`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/18818c4da69438eac459a92551130a21d9c3da2a) chore(riscv): gate remaining x86-only helpers
- 2026-09-25 [`fedacdf`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/fedacdf07474f45d9d6b948c4eb0e9d03c73773e) chore(riscv): scope architecture-specific imports
- 2026-09-25 [`ac591e8`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/ac591e85aa9700fad2fe5db272d3229250b5f377) fix(riscv): gate x86 assembly and align facade signatures
- 2026-09-25 [`582d31c`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/582d31cdd36cc1fc8e9536f08904b77dc9298eea) fix(riscv): align architecture facade interfaces
- 2026-09-25 [`157c828`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/157c82800728743e9f99803723f0915a331ea16d) feat(riscv): expand architecture facade support
- 2026-09-13 [`3898c50`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/3898c5074c07d2b5bdbd13b505a51ccfe92a0e30) feat(bootloader, kernel, abi): homemade strat9 UEFI bootloader : rewrite with scheduler and memory hardening
- 2026-08-28 [`c03feb2`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/c03feb24811b210174712aa7be5a9e097e32a80d) fix(abi): ENOTSUP 52→95, XFS EiB constant fix, decode_fixed roundtrip tests
- 2026-08-28 [`7566124`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/7566124aadef18fab94f13d84ce3fe018ade678a) More RISC-V facade
- 2026-08-27 [`3ca6d7c`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/3ca6d7c6e61014fe2ad305f22e5bf75c0bdaeebd) feat: Add U-Boot setup script and boot protocol implementation
- 2026-08-25 [`88c5283`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/88c52834c3a0af3c6f01f14f3d7364f32a862281) refactor(arch): unify x86_64 crate access via x86_crate_shim, complete riscv stubs
- 2026-08-25 [`c8ca94c`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/c8ca94c43ffb700129b00ddf661e45637515d6fc) refactor(arch): route shared code through arch::xshim, gate limine/x86 deps
- 2026-08-25 [`f3366e1`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/f3366e1db5be83bea4a1f71e16be6bcc442fbce9) refactor(arch): migrate process/ and syscall/ call-sites to arch facade
- 2026-08-25 [`4399b5f`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/4399b5f5229b096596f6fe221f5509014a258c88) test: pass 2 over full codebase — syscall, ABI data/handshake, NIC drivers, allocator
- 2026-08-25 [`88feb02`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/88feb023653dd6b3b919a743829575707f63fc24) test(abi): exhaustive L0/L1 anti-regression suite
- 2026-08-27 [`09216d7`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/09216d7c556d521ef4e05528753ca02c70950e72) Merge branch 'fix/elf-loader-hardening' into 'main'
- 2026-08-27 [`2bad5b9`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/2bad5b9b8ae1a351c26ddcc69a78488a5d659dfe) feat(elf): loader hardening (#62 #63 #64 #67 #68, groundwork #66)
- 2026-08-25 [`dc616fa`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/dc616fa7be6e693a96330d3cff49dbaac0880ef8) refactor(arch): unify x86_64 crate access via x86_crate_shim, complete riscv stubs
- 2026-08-25 [`f926367`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/f926367f65dd2ae622412ec1ccc71b4dee486a2a) refactor(arch): route shared code through arch::xshim, gate limine/x86 deps
- 2026-08-25 [`6ca7fef`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/6ca7fef90feacf3fe163cf6c5be7ba833c460e02) fix(ipc): security hardening, perf fixes and typed wire-format layer
- 2026-08-25 [`9e75f89`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/9e75f89596da79618fcd1133953aba556b3c4392) refactor(arch): migrate process/ and syscall/ call-sites to arch facade
- 2026-07-18 [`abb7dd7`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/abb7dd7e60991de111632e72ae8658adccdf8697) feat(buddy): harden, optimize, and add kernel.toml configuration
- 2026-07-17 [`fe68f9a`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/fe68f9aacb1b70b8601cbdde1423be75628255d1) fix(vfs,console,scheduler): VFS improvements, console perf, panic backtrace
- 2026-07-14 [`3a5eb69`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/3a5eb69d9b3041f89c205e184b4afe15c07ee44d) feat(silo): replace Vec with heapless::Vec for bounded fields
- 2026-07-09 [`ab22b0d`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/ab22b0d9b010dd704cf6044580b4f310c5748524) feat: 3-level IPC transport, N3 MMU thread migration, graphical silo, NIC/E1000 fixes
- 2026-06-25 [`5a3d69c`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/5a3d69c4e10c4cfc67976a837751ce50292f9032) feat: migrate input system to userspace
- 2026-06-24 [`3fea3f3`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/3fea3f3776edefa7bdc7c3a8d930c8d17b0939a6) SMP hardware debug, NVMe fixes, VGA refactor, telnetd hardening, docs

<!-- AUTO-ABI-CHANGELOG:END -->

## Changelog entries

### 0.1

- Introduced canonical `strat9-abi` crate as single source of truth.
- Unified syscall numbers in `strat9_abi::syscall`.
- Unified shared structs (`TimeSpec`, `IpcMessage`, `FileStat`, PCI types).
- Added boot handoff ABI (`KernelArgs`, `MemoryRegion`, `MemoryKind`) with magic/version checks.
- Added ABI introspection syscall `SYS_ABI_VERSION`.

## Entry template

Use this template for future ABI entries:

```text
### X.Y
- Added:
  - <new syscalls/types/flags>
- Changed (compatible):
  - <field additions, new constants, optional semantics>
- Changed (breaking):
  - <layout/numbering/semantic breaks>
- Migration notes:
  - <what userspace/kernel must update>
```
