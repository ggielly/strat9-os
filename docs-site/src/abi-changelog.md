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

- 2026-12-25 [`4e736ac2`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/4e736ac2267ae4238f8aba6c490253d36efb2d19) fix(riscv64): restore non-x86 kernel check (signal hints, TSC offset syscall gate)
- 2026-12-25 [`e0d0a7c2`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/e0d0a7c21ac95dab746796e39880d2169997f552) wip(kernel): preserve in-progress scheduler and AP CPUID fixes
- 2026-12-24 [`b009bd50`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/b009bd509985456f480db2145e6e096fce4d1682) Merge branch 'feat/linux-abi' into main
- 2026-12-24 [`adb5cf32`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/adb5cf32f3a13c8ef4adde01bdd145e740f2b8d9) feat(io_uring): add hardware-polled AHCI IOPOLL path with O_DIRECT
- 2026-12-24 [`050b9919`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/050b991931d10781b4bf02b1fd27d79d2cc3beda) docs(io_uring): qualify software IOPOLL and hardware polling blockers
- 2026-12-24 [`51ac90ed`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/51ac90edd32f48db4a40065b374ba2ee06a8afcc) fix(sqpoll): arm idle window after spawn and remove debug traces
- 2026-12-24 [`9452d008`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/9452d00869931c8d589544e884487253ada53079) feat(io_uring): run SQPOLL polling on a dedicated kthread with wakeup control
- 2026-12-24 [`9420ba49`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/9420ba499077c5a5dbbfeedb6e8879b3a34f3a11) feat(signal,vfs): seccomp TRAP siginfo, VFS pipe poll wakeups and MSG_WAITFORONE
- 2026-12-24 [`c413d6d5`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/c413d6d543b6f6974fa20693d92cadd6d62c5620) feat(vfs): fallocate modes and splice/tee flag semantics plus syscalls
- 2026-12-24 [`cdedda87`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/cdedda8763bda9d74fa1d25edf2bc01352cdf2db) test(seccomp,io_uring): TSYNC thread propagation, ADDFD cross-process/socket and advanced io_uring paths
- 2026-12-24 [`c1f2f0a5`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/c1f2f0a5634ceca9e6dadd89bf4ba1715dbc416d) feat(io_uring): FILES_UPDATE SQE, fallocate, splice/tee, shutdown and misc opcodes
- 2026-12-24 [`79d97ec0`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/79d97ec0a765430ae385bddeb548ddb97bcf5851) feat(io_uring): fixed buffers/files, FILES_UPDATE, IO_DRAIN and SQ_AFF
- 2026-12-24 [`e7b59afd`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/e7b59afdd3991ad2c0fd93d70cefb3021d6e4d56) feat(seccomp): NOTIF_ADDFD and independent USER_NOTIF listeners
- 2026-12-24 [`b649d91c`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/b649d91c4deb03fa5017631766a2b1ba071608d2) feat(cgroupns): per-silo /sys/fs/cgroup namespace view
- 2026-12-24 [`d3783520`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/d37835209c5ca6dbc3c8762f54d427e9b319c8ac) feat(netns): per-silo network namespace /net backend
- 2026-12-24 [`99b0f172`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/99b0f172853d7f2a0a537f3bbc02c683faf4ea1e) feat(linux): io_uring async queue, SQPOLL/IOPOLL and advanced opcodes
- 2026-12-24 [`0c4dfdd9`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/0c4dfdd91060046aee6824de2a81aec8497d92c9) feat(linux): per-silo hierarchical cgroup tree with inherited controllers
- 2026-12-24 [`c077bcb1`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/c077bcb1f943baa77cf84938c962c2e155193b2b) feat(linux): user namespace backend with OCI uid/gid mappings
- 2026-12-24 [`bf35fb5d`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/bf35fb5d6b8f3b1dd1bd8e4e2bc5c37480d59a3c) s9vm: add per-vCPU TSC offset in VMX/AMD-V and snapshot format v4
- 2026-12-24 [`93fc9963`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/93fc9963ccaf29ffd8bdb65fb26de8c75fc83494) feat(linux): time namespace backend with per-silo clock offsets
- 2026-12-24 [`de6bac3a`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/de6bac3a68f3eb5364e58e3f2c1d9d62da457c5c) feat(linux): seccomp USER_NOTIF listener transport and GET_NOTIF_SIZES
- 2026-12-24 [`0c4f4108`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/0c4f4108902632c69175009de8761498e7b5c63a) feat(linux): AF_UNIX SOCK_RAW and SO_PEERSEC
- 2026-12-24 [`3e7c64d1`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/3e7c64d133a67ea783f23f2bed0cdc5eb95086fe) feat(linux): seccomp strict mode and TRAP/TRACE/USER_NOTIF evaluation
- 2026-12-24 [`0a754df9`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/0a754df924c0ac06875dfcdda32b3aed812d00c9) feat(linux): SO_PEERCRED and SCM_SECURITY with SO_PASSSEC
- 2026-12-24 [`cfd9908d`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/cfd9908d621185af4d92dbe9f6b788f2e12365c6) feat(linux): blocking poll/epoll_wait/recvmmsg timeouts with wakeups
- 2026-12-24 [`bdc6b0f0`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/bdc6b0f00fa18391c5e2717805ed0698c13eb225) feat(linux): AF_UNIX datagram/seqpacket sockets and SCM_CREDENTIALS
- 2026-12-24 [`4b0ecc03`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/4b0ecc0341b8c880f33b57768b7641fa5c82e607) feat(linux): classic BPF seccomp interpreter and prctl/seccomp loading
- 2026-12-24 [`3cfb68f3`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/3cfb68f32b9f521000ca240615fdea5ffbcafc68) feat(linux): AF_UNIX pathname sockets and SCM_RIGHTS transfer
- 2026-12-24 [`e8033e92`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/e8033e92763459f70c1347ef0b90fc843d617bd8) feat(linux): waitid/getcpu, io_uring ops and network-namespace fail-closed
- 2026-12-24 [`2170bae3`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/2170bae3a655ad88aeb928a4fa811e4286ec7fb3) feat(linux): basic io_uring, OCI cgroup limits and silo seccomp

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
