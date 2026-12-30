# Kernel subsystems added to Strat9-OS

This document describes the kernel-level building blocks added for security,
storage, diagnostics, scheduling, packaging and developer-facing services.
Every module lives in `workspace/kernel/src` and is covered by host tests in
`workspace/kernel-l2-tests`.

## Summary

| Module | Purpose | Host tests |
|---|---|---|
| `privilege.rs` + `syscall/privilege.rs` | Action privileges independent of object capabilities | `kernel_privilege` |
| `errlog.rs` | Structured error log with static templates | `kernel_errlog` |
| `hardware/storage/volmgr.rs` | Logical volume manager: PV/VG/LV, mirroring, snapshots, migration | `kernel_volmgr` |
| `ipc/semset.rs` | Semaphore sets with atomic multi-sem ops and undo journal | `kernel_new_subsystems` |
| `ipc/cred.rs` | Kernel-stamped call credentials | `kernel_new_subsystems` |
| `vfs/tombstone.rs` | Dead-mount scheme that rejects I/O but allows close | `kernel_new_subsystems` |
| `process/topology.rs` | CPU topology, placement and work-stealing donor choice | `kernel_new_subsystems` |
| `process/sched_classes/fifo_mode.rs` | Real-time FIFO enqueue variants | `kernel_new_subsystems` |
| `package.rs` | Fileset apply/commit/reject and boot environments | `kernel_new_subsystems` |
| `config_store.rs` | Versioned configuration classes with migrations | `kernel_new_subsystems` |
| `silo/checkpoint.rs` | Checksummed silo checkpoint format and ABI compatibility | `kernel_new_subsystems` |
| `rbac.rs` | Roles and domains over action privileges | `kernel_new_subsystems` |
| `nvlist.rs` | Self-describing TLV name/value lists | `kernel_new_subsystems` |
| `kstat.rs` | Hierarchical statistics registry | `kernel_new_subsystems` |
| `memory/vmem.rs` | Address-space arenas with alignment, windows and child arenas | `kernel_new_subsystems` |
| `service.rs` | Service manifests, dependency order and failure explanation | `kernel_new_subsystems` |
| `trace/probes.rs` | Published trace header format and probe registry | `kernel_new_subsystems` |
| `live_update.rs` | Live kernel update staging / activation / rollback state | `kernel_new_subsystems` |

## Action privileges

`privilege.rs` defines `Privilege` (29 privileges in 7 domains), `PrivilegeSet`
(256-bit set with hierarchy closure), `PrivilegeState` (effective, permitted,
inheritable, limit) and `FilePrivileges`.

Invariants: `effective ⊆ permitted ⊆ limit`, `inheritable ⊆ limit`, with the
hierarchy closure taken into account. `restrict_limit` can only shrink the
limit. `exec` combines inheritable sets and file privileges and can never widen
the limit.

Integration:

- every `Task` carries `privileges: SpinLock<PrivilegeState>`; new tasks
  inherit the creator's state (or start unconfined for early boot threads);
- syscalls 612-615: `SYS_PRIV_QUERY`, `SYS_PRIV_RAISE`, `SYS_PRIV_LOWER`,
  `SYS_PRIV_DROP` (ABI types `PrivilegeStateData`, `PrivilegeMask` in
  `workspace/abi`);
- enforcement points: `SYS_REBOOT` (`Reboot`), `SYS_MODULE_LOAD` /
  `SYS_MODULE_UNLOAD` (`ModuleLoad`), `SYS_DEBUG_LOG` (`Debug`), priority
  escalation above the creation ceiling (`ProcessPriority` or silo admin);
- denials are written both to `audit` and to the structured error log
  (`events::ACCESS_DENIED`).

## Structured error log

`errlog.rs` provides `ErrorRecord` (fixed-size: id, timestamp, resource,
task, 32-byte detail), static `ErrorTemplate` descriptors, `ErrorLog<N>` ring
and `KERNEL_ERRORS`. Built-in events: `PAGE_FAULT`, `DEVICE_TIMEOUT`,
`OUT_OF_MEMORY`, `FILESYSTEM_IO`, `ACCESS_DENIED`.

- `/proc/errlog` prints retained records through the template decoder;
- shell command `errlog [count]` shows the latest records;
- privilege denials are recorded as `ACCESS_DENIED` events.

## Logical volume manager

`volmgr.rs` implements a pure volume group:

- physical volumes tracked as coalescing free-run maps;
- `create_lv`, `extend_lv`, `delete_lv`, `snapshot_lv`, `break_sharing`
  (copy-on-write on shared extents), `migrate_pv`, `remove_pv`;
- mirroring from 1 to 3 copies with distinct physical volumes per extent;
- `map_block(lv, block, copy)` translates a logical block to
  `(PhysicalExtent, offset)`: the block-device integration point.

Operations are all-or-nothing: failed allocations and migrations roll back
their partial changes.

## Semaphore sets and undo

`ipc/semset.rs`:

- `SemaphoreSet` holds non-negative values, applies a list of `SemOp`
  atomically, supports `IPC_NOWAIT`-style zero waits and range checks up to
  `SEMVMX`;
- `UndoLog` coalesces per-`(set, semaphore)` inverse adjustments; `SEM_UNDO`
  operations record them and `apply_undo` reverses them with clamping at exit.

`ipc/cred.rs` adds `CallCred`, a kernel-stamped identity/privilege snapshot for
synchronous IPC calls; `CallCred::from_task` and `CallCred::current` capture it.

## VFS tombstone

`vfs/tombstone.rs` provides `TombstoneScheme`. After a forced detach, existing
handles can still be closed (`close` succeeds) while `open`, `read`, `write`
and `sync` fail with `NotFound`.

## Scheduling

- `process/topology.rs`: topology tree (nodes, cores, SMT siblings), least
  loaded CPU placement honoring affinity masks, same-node first and fallback
  donor selection for work stealing based on `stealable` work.
- `process/sched_classes/fifo_mode.rs`: `FifoMode` (`HeadAfterSleep`,
  `AlwaysHead`, `WeakPreempt`) with enqueue-at-head and preemption rules.

## Packaging and boot environments

`package.rs`:

- `Version` (four-part, ordered, parseable), `FileSet` with prerequisites and
  digests;
- `PackageStore`: `apply` keeps the previous version, `reject` restores it,
  `commit` discards rollback data; missing/outdated prerequisites are rejected;
- `BootEnvironments`: create environments with kernel/manifest digests,
  activate with history, `rollback`, digest verification.

## Configuration store

`config_store.rs` stores values per `(class, key)` with one schema version per
class. `migrate` transforms every value of a class before bumping its version;
a single failure leaves the store unchanged, and downgrades are rejected.

## Silo checkpoints

`silo/checkpoint.rs`: deterministic binary `SiloCheckpoint` with magic, format
version, silo ABI version, named entries and FNV-1a checksum. Decoding rejects
truncation, corruption and excessive nesting; `AbiVersion::compatible_with`
checks major/minor compatibility for restoring on a host.

## RBAC

`rbac.rs` defines `Role` (privilege bundle) and `RbacPolicy`: roles are
assigned to users inside a domain; domain `0` is global and inherited by every
domain; `can(user, domain, privilege)` evaluates the union through the
privilege hierarchy.

## Shared formats and observability

- `nvlist.rs`: self-describing TLV lists with typed values, nested lists,
  unknown names/types skipped for forward compatibility, depth and size
  limits;
- `kstat.rs`: `KstatRegistry` keyed by `module:instance:name` with typed
  values, counters, signed gauges, strings and formatted output; the shared
  `KERNEL_KSTATS` registry is exposed as `/proc/kstat` and through the shell
  `kstat [module]` command, and privilege syscalls record raise/lower/drop/denied
  counters;
- `trace/probes.rs`: 32-byte versioned `TraceHeader` with magic and
  validation, plus `ProbeRegistry` for `provider:module:function:name` probes;
- `service.rs`: service manifests with `requires` (hard) and `after`
  (ordering), deterministic dependency order, cycle/missing dependency errors,
  and recursive `why_down` explanations;
- `memory/vmem.rs`: `VmemArena` with quantum, alignment phase, address window,
  no-crossing constraints and child arenas;
- `live_update.rs`: `LiveUpdate` stages an image, verifies its digest, keeps
  the running image for rollback and consumes the rollback on use.

## Verification

```sh
# Kernel target
cargo check -p strat9-kernel --target x86_64-unknown-none

# Host tests (run from workspace/kernel-l2-tests)
cargo test --test kernel_privilege --test kernel_volmgr --test kernel_errlog
cargo test --test kernel_new_subsystems
```

## Known limits

- The storage, IPC, VFS, scheduler and service modules expose mechanisms and
  tests; wiring them into syscall dispatch, mount tables and the boot path is
  incremental work tracked separately.
- `PackageStore` and `BootEnvironments` model state transitions and digests;
  filesystem serialization and bootloader hand-off live outside the module.
- `LiveUpdate` tracks state and digest verification only; the architecture
  hand-off (quiesce, page-table switch, CPU trampoline) is not implemented
  here.
