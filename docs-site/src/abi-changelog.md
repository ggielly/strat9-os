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

- 2026-12-30 [`9ca94d5b`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/9ca94d5b88aa7dc71db55db2d471be9352c75337) clean up unused dependencies across multiple Cargo.toml files and crates update
- 2026-12-30 [`bdfe1e1f`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/bdfe1e1f01c1b2e26e1980e7e61291eb4abd1cb1) Merge remote-tracking branch 'origin/main'
- 2026-12-30 [`4ac176f5`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/4ac176f57e91726600821525ff86983a6efb2ad6) Merge branch 'feat/s9vm-vmotion'
- 2026-12-30 [`7f21a2d9`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/7f21a2d9d145ef0c072f7586e88f93008ce8ae6c) Merge branch 'feat/s9vm-display-console' into 'main'
- 2026-12-30 [`80395563`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/80395563848b1e7b6227148df244bad58c6a8aad) Merge branch 'timer-refactor'
- 2026-12-30 [`563f42b3`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/563f42b3a3db959723b2abede49828869cea53f1) timer: tickless idle, ns accounting, itimer cpu time and hw split
- 2026-12-30 [`603a5ea4`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/603a5ea4861ab2dedb3b93cbc1a96ec1397c5cac) Merge remote-tracking branch 'origin/main' into feat/s9vm-l0-engine
- 2026-12-30 [`e83c87b7`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/e83c87b7a406a47ccbb53351559b89e0465fec1a) feat(kstat): expose kernel statistics via /proc/kstat, shell and privilege counters
- 2026-12-30 [`bfde35df`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/bfde35df19da7cdc5566d71b935ec5432bb21247) feat(s9vm): finish L0 fixes for CR transitions, events, MSRs, clocks and Pc defaults
- 2026-12-30 [`4ad47126`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/4ad47126b6aa28f99060904ca6ed4119fc45f18b) fix(s9vm): close migration/snapshot review gaps
- 2026-12-30 [`1f4c7570`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/1f4c75701f1f04c79eba1fdcb0e73d6e04ec678e) feat(errlog): expose /proc/errlog and shell command, record privilege denials
- 2026-12-30 [`2386116e`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/2386116e300006e0a90d843e98838ad037241eee) feat(privilege): wire action privileges into tasks, syscalls and audit
- 2026-12-30 [`068fe636`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/068fe6368e454565748ae35ad05fbc95359c57c7) feat(s9vm): wire Linux bzImage 64-bit boot protocol through daemon
- 2026-12-30 [`2f9a0eed`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/2f9a0eed446236e9e799d610cd25af1f0b15549f) fix(s9vm): snapshot complete CPU state and export guest truth (M1-B review)
- 2026-12-30 [`b0b516ef`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/b0b516ef64e391849212974b5095e0cde4c24505) fix(s9vm): harden migration state machine and world gating (M1-C review)
- 2026-12-30 [`61462bcf`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/61462bcf4cf7f546e1426f8a27574e2df17eb6fb) timer: per-cpu one-shot deadline queue and ns timebase
- 2026-12-30 [`8911cda0`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/8911cda04f5ee420124219d9c70009925509ef4b) feat(s9vm): cold local migration session foundation (M1-C)
- 2026-12-30 [`553da120`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/553da120c59ae05046626d5c85faa1242b09d446) feat(s9vm): persist complete CPU state in snapshots (M1-B)
- 2026-12-30 [`ee448d75`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/ee448d752fb2ad2bf0c0f968887591912d473054) feat(s9vm): apply L0 engine fixes for CR0/CR4, CPUID, MSR, time and ports
- 2026-12-30 [`fe49878a`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/fe49878ab97ac3b5c744a7ef076298d1a1c90df3) fix(s9vm): repair vMotion foundation (M0)
- 2026-12-30 [`92994e43`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/92994e43973ba9c77c1ab9fbaf6811488b7f0562) feat(s9vm): advertise absolute pointer and send tablet events from canvas
- 2026-12-30 [`4220c90a`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/4220c90afbae23f6eea0eb353bdd27b1c1f48331) feat(s9vm): add graphical display console pipeline
- 2026-12-30 [`2be4b2a4`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/2be4b2a429193a23d218894fdd51547162809199) feat(hardware): device registry, declarative driver registry and multi-NIC IRQ dispatch
- 2026-12-28 [`ab750a3c`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/ab750a3c28165ed0fd97bf745adb1650feadc0ac) fix(s9vm): time-slice long guests, drop the SYS_VMM_RUN timeout
- 2026-12-28 [`497ba8c9`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/497ba8c95f347a908310196052906a8fb5e59433) test(s9vm): add long-running guest reproduction (currently red)
- 2026-12-28 [`4af507b0`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/4af507b0cae0713bf1c764e95105512a1bb21b45) Refactor HTTP API and enhance file management
- 2026-12-25 [`b124ede6`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/b124ede671e241e84939fd578f6b2833818e8fea) Refactor scheduler and timer operations for dynamic TIMER_HZ
- 2026-12-25 [`b2c3ef1f`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/b2c3ef1fefd775a1f05efb3f6279cf0ff37c6314) fix(riscv64): restore non-x86 kernel check (signal hints, TSC offset syscall gate)
- 2026-12-25 [`ce63b4b8`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/ce63b4b8afcc0cd09bc80de2a7ac22bcd8ac65a9) wip(kernel): preserve in-progress scheduler and AP CPUID fixes
- 2026-12-24 [`06522e26`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/06522e265fc951bec7fe691ca1dd74c073e13c35) Merge branch 'feat/linux-abi' into main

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
