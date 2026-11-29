# ABI Changelog

This page tracks ABI evolution for `strat9-abi`.

## Versioning policy

- **Major** (`ABI_VERSION_MAJOR`) changes only for incompatible wire/layout changes.
- **Minor** (`ABI_VERSION_MINOR`) changes for backward-compatible additions.
- **No silent renumbering** of existing syscall IDs.
- **`repr(C)` and explicit size checks** are mandatory for exported ABI structs.

## Boot handoff ABI (`strat9_abi::boot`)

The bootloader/kernel handoff has its own version, `STRAT9_BOOT_ABI_VERSION`,
independent from the syscall `ABI_VERSION_*` above. The kernel refuses to
boot when it does not match exactly.

| Version | Change |
| --- | --- |
| 2 | First documented handoff (`KernelArgs`, framebuffer, modules) |
| 3 | Framebuffer channel masks |
| 4 | BSS virtual range fields |
| 5 | `MemoryKind::Bad` (4) and `MemoryKind::AcpiNvs` (5); layout unchanged (132 bytes) |

## 0.5 - scheduling syscalls and IPC timeouts

Backward-compatible additions (`ABI_VERSION_MINOR = 5`).

- **Added:** syscalls `SYS_SCHED_SET(345)`, `SYS_SCHED_GET(346)`,
  `SYS_SCHED_SETAFFINITY(347)`, `SYS_SCHED_GETAFFINITY(348)`,
  `SYS_SCHED_INFO(349)`; `data::SchedInfo` (96 bytes) and
  `SCHED_INFO_FLAG_RT_DEGRADED`; policy constants `SCHED_POLICY_*`.
- **Added (timed variants):** `SYS_IPC_SEND_TIMEOUT(213)`,
  `SYS_IPC_RECV_TIMEOUT(214)`, `SYS_IPC_CALL_TIMEOUT(215)`,
  `SYS_CHAN_SEND_TIMEOUT(225)`, `SYS_CHAN_RECV_TIMEOUT(226)`,
  `SYS_SEM_WAIT_TIMEOUT(235)`, all taking a relative `timeout_ns`
  (`0` = wait forever).
- **Added (tracing):** `SYS_TRACE_CTL(602)`, `SYS_TRACE_READ(603)`,
  `data::TraceRecord` (96 bytes), `data::TraceStats` (16 bytes), and the
  `TRACE_CTL_*` / `TRACE_CAT_*` constants. Both calls require silo-admin.
- **Unchanged:** `SYS_IPC_SEND/RECV/CALL`, `SYS_CHAN_SEND/RECV` and
  `SYS_SEM_WAIT` keep their existing signatures and blocking semantics.
  The timed variants were given new numbers on purpose: a pre-0.5 binary
  calling the old syscalls never has to be reinterpreted as passing a
  timeout (an unused argument register is undefined, not zero).
- **Changed (error):** a `SYS_IPC_REPLY` whose reply slot was cancelled
  (timeout, dead client) now returns `EPIPE` instead of `EBADF`.

## Planned: ABI 1.0 : IPC v2

Incompatible change, hence a **major** bump (`ABI_VERSION_MAJOR = 1`).
Specified in [IPC ABI v2 Specification](./ipc-abi-v2.md); the types and
syscalls 270–283 are implemented but unreleased (§16 of the specification).

- **Added:** syscalls 270–285 (endpoints, mint, call/reply, notifications,
  namespace bind/lookup, memory objects), 286–289 reserved; errno
  `EMSGSIZE = 90` and `ECANCELED = 125`; `MsgHeader`, `CapXfer`, `MsgBuf`,
  `MsgCall`, `RingHeader`; `AsyncOp` 13–17 and `Cancel` 254;
  generation-tagged handle encoding.
- **Changed:** `SYS_HANDLE_DUPLICATE` takes a `rights` mask.
- **Removed:** syscalls 200–208, 210–211, 220–224, 230–234, 260–264,
  105–107 and 4 (`SYS_HANDLE_GRANT`); `AsyncOp` 10–12; the fixed 1 KiB
  `IpcMessage`.
- **Transition:** the kernel keeps the 0.x IPC behind an `ipc-v1` feature
  until `init` and the strates are migrated (phase 2 of the plan).

<!-- AUTO-ABI-CHANGELOG:START -->

## Current version

- `ABI_VERSION_MAJOR = 0`
- `ABI_VERSION_MINOR = 5`
- Packed: `0.5`

See:

- [crate root constants](./api/strat9_abi/index.html)
- [syscall numbers](./api/strat9_abi/syscall/index.html)
- [ABI data structs](./api/strat9_abi/data/index.html)

## Recent ABI updates (auto-generated)

- 2026-11-29 [`6d09cd32`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/6d09cd3202679d26fb44d73a11ad6d13246bac94) feat: add live demo page with QEMU and noVNC integration
- 2026-11-29 [`a3ec0b1e`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/a3ec0b1e157c1f1440c03bda81ac49ee910d7c4f) Refactor SMP and scheduler components for improved stability and performance
- 2026-11-20 [`a41419e3`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/a41419e35650f1755930fb1ed2f5a2b51acfc276) feat: enhance semaphore syscalls and add IPC tracing
- 2026-11-20 [`be7b9557`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/be7b9557435820b24b81d62d081dda0f3015db5f) Implement timeout functionality for IPC channels, ports, and semaphores
- 2026-11-19 [`9e38dc1f`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/9e38dc1f0f1429f285f986f631319d22ce593b3b) Implement terminal core with ANSI support, scrollback buffer, and stress test client
- 2026-11-18 [`3755e9b5`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/3755e9b57e7528609e08c268de88bcb5e146d5cd) Refactor CPU feature detection, improve boot beeps, and enhance namespace management
- 2026-11-17 [`637fe011`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/637fe011da690b1b7461681c88b23d5dc8aef459) refactor: rename display to vasistas across the codebase
- 2026-11-17 [`88835c97`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/88835c97d02eaeba2209faae3b4f91fae8c66d1e) Implement utimens syscall for setting file access and modification times
- 2026-11-17 [`872da724`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/872da724d6234bc4384914c23549528876b80906) feat: add support for STAT, RENAME, LINK, and CHMOD operations in VFS
- 2026-11-17 [`5048d970`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/5048d970f1d3f7ad8f74bf4af4a7400422137d62) feat: add PS/2 keyboard and mouse input normalization
- 2026-11-15 [`5f885b88`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/5f885b88b5e7daff829736249c1c7a1f171e84e8) feat(abi): update ABI version to 0.4 and add SYS_SILO_GRANT_RESET syscall for grant management
- 2026-11-15 [`eeee011c`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/eeee011c60f5825c391e2fcfc6ff96ffb83b0c00) feat: implement SYS_SILO_GRANT syscall for per-subsystem access control
- 2026-11-14 [`44659ec6`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/44659ec67150e08452132a0351e790ab873d2d3d) feat(abi): update ABI version to 0.2 and add new syscalls for command line handling and reboot functionality
- 2026-11-14 [`85ead648`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/85ead648468b2d4a5e529e79d85246e2f86503cc) Enhance CPU management and signal handling
- 2026-11-14 [`027db2d6`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/027db2d6f758ac89e861029508f34a1361acba7d) feat(kernel): improve boot timestamp recalibration and streamline memory management
- 2026-11-14 [`a646825b`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/a646825b400197a7fc992d94afc7cfb6fdc472c0) feat(async): implement SYS_ASYNC_CANCEL for cancelling parked operations and update related error handling
- 2026-11-14 [`dc39621c`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/dc39621c30447cae985c9066b6d7a9787f265d44) Implement IPC v2 enhancements: add memory object management, async operations, and quota handling
- 2026-11-14 [`07a23283`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/07a232835865553d4b418d5689bd4b31675f04cd) Implement IPC v2 enhancements and self-tests
- 2026-11-14 [`1399332b`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/1399332b703a2c5488bfa7751c5eb6e698d8edc7) Implement IPC ABI v2: Core functionality, notifications, namespace management, and syscalls
- 2026-11-14 [`3f49a10e`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/3f49a10edb2d0c9ec36a43d9352adfb050651c82) Refactor capability table access to use shared references
- 2026-11-13 [`7f7f298f`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/7f7f298f4f81c5a9ff3e0354df4a1cdcbe22ce8c) cargo fmt
- 2026-11-13 [`3d4facd9`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/3d4facd92dadd522c187c43c9c3f5c65107227dc) Implement silo destruction functionality
- 2026-11-11 [`c802e7f0`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/c802e7f0ac75a4e7e4cd4d95b5807933909b0e5f) feat(s9vm): mirror world IOMMU mappings into the host VT-d backend
- 2026-11-11 [`89bd0707`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/89bd0707468317006f2bc01913bd1d85395d02e4) Refactor SMP and TLB handling, improve signal delivery and framebuffer operations
- 2026-11-10 [`a197e518`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/a197e518b387083655f67a3286446b3ab26ec660) feat(s9vm): report I/O data and instruction length on policy exits (ABI v7)
- 2026-11-10 [`4abc19ca`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/4abc19ca4e18abf401979521148b2dcfa36b82c4) feat(s9vm): SYS_VMM_LOAD_DISK provisions a world disk image
- 2026-11-10 [`e0f60835`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/e0f60835676c506a5088e5a51840f7c289c587c7) feat(s9vm): wire SYS_VMM_MAP_IOMMU to the per-world IOMMU domain
- 2026-11-10 [`646843d3`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/646843d3393dc14d04862fb3403c521e81a06a85) fix(syscall): align ENOTSUP with the Linux errno table
- 2026-11-10 [`18b475c1`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/18b475c14efd204008acec9e91714369bb0eb4e6) feat(s9vm): guest modules and command line, bounded vCPU task diagnostics, APIC timer scaling
- 2026-11-10 [`7b42e92b`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/7b42e92b2c9bd7f18fae410183a99be0d71a6544) feat(components): expose the full s9vm syscall range to userspace

<!-- AUTO-ABI-CHANGELOG:END -->

## Changelog entries

### 0.1

- Introduced the canonical `strat9-abi` crate as single source of truth.
- Unified syscall numbers in `strat9_abi::syscall`.
- Unified shared structs (`TimeSpec`, `IpcMessage`, `FileStat`, PCI types).
- Added the boot handoff ABI (`KernelArgs`, `MemoryRegion`, `MemoryKind`) with magic and version checks.
- Added the ABI introspection syscall `SYS_ABI_VERSION` (900).

### Boot handoff ABI — tracked separately

The boot struct is versioned on its own counter, not on `ABI_VERSION_*`.

| Version | Struct | Size | Notes |
| --------- | -------- | ------ | ------- |
| 2 | `KernelArgs` | 132 B | Superseded. Still described in `workspace/bootloader/README.md` |
| 3 | `KernelArgs` | 132 B | Superseded |
| **4** (`STRAT9_BOOT_ABI_VERSION`) | `KernelArgs` | **132 B** | Current. Adds `bss_virt_base` / `bss_virt_size`, drops the `stack_base` / `stack_size` fields in favour of passing the stack in registers to `paging::context_switch` |

`STRAT9_BOOT_MAGIC = 0x5354_3942` (`"ST9B"`). The size is asserted at compile time in two places in `workspace/abi/src/boot.rs`.

### Errno corrections

| Date | Change | Detail |
|------|--------|--------|
| 2026-08-28 | `ENOTSUP` 52 → **95** | Aligned with Linux `EOPNOTSUPP` so musl/relibc map 1:1. Pinned by `workspace/abi/tests/errno_abi.rs:57` |

> **Open inconsistency.** `strat9_abi::errno::ENOTSUP` is 95, but the kernel's `SyscallError::NotSupported` in `workspace/kernel/src/syscall/error.rs` is still `-52`, so the kernel currently emits a value the ABI does not define. `SyscallError` also lacks `ELOOP` (40), `EAFNOSUPPORT` (97), `EADDRINUSE` (98) and `ECONNREFUSED` (111), which the ABI does define. See [Syscall Reference → `ENOTSUP` numbering](./syscalls.md#enotsup-numbering).

### Flag layout

| Date | Change | Detail |
|------|--------|--------|
| initial | `OpenFlags` defined as a bitflag set | Access mode is a 2-bit field (`READ`/`WRITE`), **not** a 0/1/2 enum. `posix_oflags_to_strat9()` performs the POSIX translation |
| initial | `MapFlags` declared with `MAP_NORESERVE`, `MAP_GROWSDOWN`, `MAP_LOCKED`, `MAP_POPULATE` | The kernel's `sys_mmap` rejects these bits with `EINVAL`. See [Syscall Reference → `MapFlags` vs the kernel's `MAP_*`](./syscalls.md#mapflags-vs-the-kernels-map) |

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
