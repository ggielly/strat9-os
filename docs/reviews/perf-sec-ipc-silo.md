# Performance & Security Review — IPC / Capabilities / Silos / Namespace / Audit / Crypto / Entropy

Branch: `review/perf-sec-ipc-silo`
Worktree: `/home/etc/src/strat9-os/wt-ipc`
Date: 2026-12-24 (review baseline `5ae24cdf`)

## Scope & method

Reviewed real implementation under:

- `workspace/ipc-core/**`
- `workspace/kernel/src/ipc/**`
- `workspace/kernel/src/silo/**`
- `workspace/kernel/src/capability.rs`
- `workspace/kernel/src/namespace/**`
- `workspace/kernel/src/audit.rs`
- `workspace/kernel/src/crypto.rs`
- `workspace/kernel/src/entropy.rs`

`docs/silo_security_model.md` is not present in this worktree (only in the main
worktree); its status table was treated as design intent, not evidence. Real
code was audited instead. The design's IPC coloration (`IpcLabel`,
`is_flow_allowed`, `allowed_ipc`), family profiles and BSM audit model remain
unimplemented in the reviewed code as that document warns.

## Module checklist

| Module | Reviewed | Outcome |
|---|---|---|
| `ipc-core/src/lib.rs` | handles, rights, endpoints, call/reply, notif, notif bind, exit, transfer modes | Fixed duplicate MOVE, attenuated MOVE EP_RECV ref leak, one-to-one notif binding/close cleanup; tests added |
| `ipc-core/src/tests.rs` | existing 27 tests + 3 new regressions | Pass |
| `ipc/message.rs` | fixed-size ABI struct, label type | No bounds issue; `IpcLabel` has no enforcement callers (design gap) |
| `ipc/port.rs` | bounded queue, wait/deadline, owner destroy, cleanup | Fixed destroyed-port queued-call hang; drain now fails calls with EPIPE |
| `ipc/channel.rs` | typed MPMC + `SyncChan` | No new correctness issue; checked destroy/wake/disconnect paths |
| `ipc/reply.rs` | sync/async reply slots, authorization, deadline, async copy | Fixed cross-address-space reply write in responder context and lock scope; EFAULT reported |
| `ipc/semaphore.rs` | counting semaphore, wait CAS, post overflow, destroy | Fixed lost-permit wait on weak-CAS failure; tests added |
| `ipc/shared_ring.rs` | frame allocation/ownership, ring registry, v1 creation | Fixed v1 ring backing accounting (creator silo), global ring cap; checked `MemObject` path |
| `ipc/lockfree_ring.rs` | `ArrayQueue` ring, frames, errors | Bounds/overflow checks present; residual pop/re-push ordering risk noted below |
| `ipc/mailbox.rs` | intrusive LIFO mailbox + int pool tagged pointers | Verified copy-before-recycle, pool ABA tag; residual 16-bit tag wrap note |
| `ipc/n1.rs` | event encode/decode, static mailboxes | No issue |
| `ipc/quota.rs` | per-process channel/queue/byte quota | Verified locked reservation/rollback semantics |
| `ipc/lifecycle.rs` | multi-handle resource destruction | Fixed IpcPort teardown owner lookup (last closer cannot be actual owner) |
| `ipc/transport.rs` | transport manager, policy matrix, cache, vectored send | Fixed unchecked vectored length overflow; clamped direct ring capacity; N3 create fails closed |
| `ipc/n3.rs` | N3 frame/ASM/PCID/recv/path | Migration is disabled (`N3_MIGRATION_ENABLED=false`); added recv fail-closed guard. Pre-enable race documented below |
| `ipc/test.rs` | runtime ping-pong/channel/semaphore tests | Not host-runnable; inspected |
| `ipc/v2/mod.rs` | call slot registry, cleanup scans | Weak pruning / cleanup reviewed; no issue |
| `ipc/v2/endpoint.rs` | reservation, queue depth, pop/push, call states, notif bind, close | Reviewed lock order and refcounts; no new defect |
| `ipc/v2/handle.rs` | generation handle table, reservation tokens, duplicate/fork_clone/remove_all | Reviewed generation retirement/reservation invariant; no reachable stale-token UAF found |
| `ipc/v2/notif.rs` | OR word, wait/swap, single-endpoint binding | Verified signal/take race and bind/unbind ownership |
| `ipc/v2/memobj.rs` | page-rounded mem object, mapping rights, frame refs | Verified rights checks and fresh per-page mapping identities; perf note below |
| `ipc/v2/async_ops.rs` | parked async ops, poll/submit/cancel/drop | Fixed missed-event lost wakeup (epoch handshake) and bounded parked list |
| `ipc/v2/quota.rs` | silo IPC/memory charges and waitqueue | Verified RAII release on drop; release/wake path |
| `ipc/v2/selftest.rs` | kernel selftest coverage | Inspected; confirms notification rebind EBUSY matches model fix |
| `silo/mod.rs` | SID/tier/mode, pledge/unveil/sandbox, config, grants, module loading/start, events, console, faults | Fixed config state guard, sandbox immutability, admin flag tier check, module header checks, path label validation, console sandbox check |
| `silo/grant.rs` | grant parse/match, current-task PATH/PCI checks | Fixed path traversal/NUL validation, PCI high-bit rejection, v1 namespace lookup/unveil/sandbox enforcement |
| `silo/memory_account.rs` | silo memory + IPC counters RAII | Reviewed saturating/atomic accounting; no issue |
| `silo/silo_test.rs` | runtime silo selftests | Not host-runnable; inspected |
| `capability.rs` | CapId, permissions, table insert/remove/clone, manager refcounts, release | Fixed double registration, fork clone ID aliasing, Pci/File review; fixed pre-existing failing intersection test |
| `namespace/mod.rs` | v1 prefix table + owner metadata | Fixed canonicalization/traversal rejection; tests added under L2 |
| `namespace/v2.rs` | v2 exact endpoint namespace | Fixed canonicalization/traversal rejection; ownership checks verified |
| `audit.rs` | ring push/recent/total_count | Fixed seq overflow; added overwritten counter (no dropped-event consumer) |
| `crypto.rs` | trusted key store, signature verification, CMOD bounds | Fixed fail-open stub → fail-closed; checked offset overflow; tests added |
| `entropy.rs` | pool seeding, IRQ entropy, extraction | Replaced deterministic extractor with rekeying ChaCha20 DRBG, real CPUID-gated RDRAND seed, timing fallback warning; tests added |

## Findings

### Fixed

| Sev | Finding | Location | Fix |
|---|---|---|---|
| Critical | `verify_signature` stub returned `Valid` for any non-zero signature once a key id was trusted (verification disabled for LLVM bug but fail-open) | `workspace/kernel/src/crypto.rs:162` | Fail closed (`InvalidSignature`, warning); added regression test. CMOD loading also now rejects unsigned CMOD and checks header/signature offsets with checked arithmetic (`silo/mod.rs:1275`) |
| High | Legacy `AsyncRing` reply wrote the 64-byte `IpcMessage` using `UserSliceWrite` in the **responder's** active address space while holding `REPLIES` lock, from caller-supplied `reply_buf`; copy failure still completed with `0` | `workspace/kernel/src/ipc/reply.rs:352` | Reply slot removed under lock, lock dropped, copy into target task's validated writable user pages via target page tables under `USER_COPY_LOCK`; CQE `-EFAULT` on failure (`reply.rs:429`, `489`) |
| High | `create_capability` registered a cap globally and `CapabilityTable::insert` registered it again; `resource_capability_count` never reached 0 → channels/semaphores/rings/ports/transports leaked; `create_dma_capability` same path | `workspace/kernel/src/capability.rs:611` (and insert) | `register_capability` idempotent per `CapId`; DMA path uses it; added regression test |
| High | `CapabilityTable::clone` (fork) copied identical `CapId`s into child; child close revoked parent's global cap and destroyed shared multi-handle resources | `workspace/kernel/src/capability.rs:286` | Clone assigns fresh `CapId`s, re-registers refs, retains per-id memory-region handles; test added |
| High | v1 `SYS_IPC_CONNECT` path helper only checked silo PATH grants; bypassed `RegistryMode::LOOKUP`, unveil and sandbox restrictions | `workspace/kernel/src/silo/grant.rs:279` | `check_current_task_path` now enforces unveil path policy and silo sandbox + LOOKUP for lookup (`need_write=false`); namespace validation rejects malformed paths before resolve |
| High | Namespace prefix resolution accepted `.`/`..`/duplicate slash; lexical prefix matching could be bypassed by `..` segments in v1 and v2 bindings | `workspace/kernel/src/namespace/mod.rs:59`, `v2.rs:86` | Canonicalization rejects NUL and dot segments, collapses slashes; v1/v2 bind/lookup/unbind/owner paths canonicalized; L2 tests added |
| Medium | `ipc/v2/async_ops` missed-event lost wakeup: event between first nonblocking attempt and `PARKED` publish (or while `poll` detached ops) left op parked until unrelated event | `workspace/kernel/src/ipc/v2/async_ops.rs:165`, `256`, `301` | Event epoch handshake + fast-path re-kick; parked ops bounded per ring/global |
| Medium | Semaphore `wait_deadline` closure returned `None` on a single weak-CAS failure/race, sleeping with a permit available | `workspace/kernel/src/ipc/semaphore.rs:82` | Retry loop inside condition closure; tests added |
| Medium | Destroyed port dropped queued call messages silently (waiters could hang); IpcPort final destruction used last closer's TaskId, causing `NotOwner` leak | `workspace/kernel/src/ipc/port.rs:275`, `lifecycle.rs` | Destroy drains queued messages with EPIPE replies; lifecycle destroys using registry's authoritative port owner |
| Medium | Silo `sys_silo_config` editable guard checked only subset of fields, allowing hidden limits/mode-adjacent fields to mutate running silos; sandboxed silo could be reconfigured/granted/attached; `SILO_FLAG_ADMIN` allowed on non-SYS/User tier | `workspace/kernel/src/silo/mod.rs:2599`, `2676`, `2754`, `2784`; `create_silo` | Reject config while non-editable; reject sandboxed policy/grants/module attach; require non-User SYS family for admin flag; atomic staged grant apply |
| Medium | Module loader accepted unsigned CMOD (clearing signed flag bypassed signature), allowed code/data to overlap unsigned header, unchecked offset arithmetic; path-derived label unvalidated | `workspace/kernel/src/silo/mod.rs:1275`, `1677`, `grant.rs:134` | Require signed CMOD, require code/data/tables after header, checked adds, label validation, safe PATH grant parse, PCI high-id rejection |
| Medium | Entropy pool `extract_block` was a pure function of unchanged pool → repeated identical 8-byte output blocks; `seed_from_rdrand` never called RDRAND (TSC×LCG); RMW races in `add_entropy`; weak credit | `workspace/kernel/src/entropy.rs:117`, `149`, `188` | Replaced with ChaCha20-based rekeying DRBG under IRQ-safe SpinLock; CPUID-gated RDRAND seeding + timing fallback warning; sequential output independent; `add_entropy` mixes under lock; tests pass under temp host harness |
| Low | `send_vectored` default summed lengths without overflow check; direct transport ring capacity unbounded | `workspace/kernel/src/ipc/transport.rs` | Checked add returns MessageTooLarge; capacity clamped 4..4096 |
| Low | v1 shared rings were uncharged to creator silo and global ring count uncapped | `workspace/kernel/src/ipc/shared_ring.rs:157` | Charge page-rounded backing to creator silo account on `create_ring`, release on drop; MAX_RINGS=1024 |
| Low | Audit `next_seq += 1` overflow and silent overwrite of oldest ring entries | `workspace/kernel/src/audit.rs:105` | Wrapping sequence/total count, `overwritten_count()` counter |
| Low | Model diverged from kernel: duplicate MOVE accepted; attenuated MOVE leaked EP_RECV ref; notification binding allowed two endpoints/close left stale binding | `workspace/ipc-core/src/lib.rs:789`, `870`, `1166`, `1377` | Aligned model with kernel (reject duplicate MOVE, release attenuated RECV ref, Busy on double bind, unbind on endpoint close); 3 new tests |
| Low | `enforce_console_access` allowed SYS/DRV/NET family output even when sandboxed | `workspace/kernel/src/silo/mod.rs:3552` | Sandboxed silos must fall through to Console capability check |

### Unfixed / residual risk

| Sev | Finding | Location | Status / reason |
|---|---|---|---|
| Critical (availability/security) | Ed25519 verification implementation remains disabled (commented due LLVM backend crash; no dependency enabled). Fail-closed now rejects all signed CMOD modules until verification is restored in a supported build configuration | `workspace/kernel/src/crypto.rs:162` | Blocker: restoring `ed25519-dalek` requires dependency/toolchain fix (Cargo.lock change); reported, not attempted |
| High | ELF module loading path does not authenticate signatures at all; `sys_module_load`/`kernel_spawn_strate` are admin/shell gated but an admin-loaded ELF is trusted unsigned. CMOD header metadata (entry_point/flags/offsets) is outside signed payload by format design | `workspace/kernel/src/silo/mod.rs:2249` (`sys_module_load`), `elf.rs` (out of scope) | Architecture/format change; structural bounds added but metadata authentication requires format/loader redesign. Admin-only mitigates user access |
| High | Design IPC coloration (`IpcLabel`, Biba flow/family `allowed_ipc`) is defined only as a type (`message.rs:32`), never stamped/checked on send/receive; design's "USER cannot send to DRV" is not enforced by real code | `docs/silo_security_model.md` (design), `ipc/message.rs:32` | Explicitly unimplemented in design spec; not a code regression. Family grants only partially restrict hardware/path grants in silo |
| Medium | Legacy v1 `SYS_IPC_BIND_PORT` special-cases `/net` and `/srv/strate-*` to bypass live-foreign-owner protection; any eligible binder can replace those entries (hot-restart policy too broad) | `workspace/kernel/src/syscall/ipc_port.rs:562` | Outside listed edit scope; namespace table itself has no auth argument, syscall did auth checks. Recommend owner allowlist/restart token |
| Medium | Capability grants via `sys_handle_grant`/`sys_handle_grant_to` do not enforce target silo mode ceiling/family profile (design §5.5); target task capability table can receive resources exceeding policy | `workspace/kernel/src/syscall/dispatcher.rs:942`, `973` | Outside listed edit scope; kernel mode ceiling mechanism not present. Recommend implement in dispatcher |
| Medium | `LockFreeRing::read`/`try_read` pop then re-push on `BufferTooSmall`; concurrent producer can refill freed slot causing push-back failure and silent message drop, or reorder message to tail | `workspace/kernel/src/ipc/lockfree_ring.rs:164`, `219` | Acknowledged in source comment; `ArrayQueue` lacks non-consuming peek. Needs a design change (peek/len header or locking) |
| Medium | Silo memory limits default `mem_max=0` unlimited; v2 `MemObject` creation is charged per-silo but no global cap (only handle-table 256 × 64 MiB upper bound), enabling memory exhaustion from unprivileged silo with default config | `workspace/kernel/src/silo/mod.rs` (`SiloConfig::default`), `ipc/v2/memobj.rs` | Partially mitigated v1 rings (global MAX_RINGS + charge); recommend global/fallback budget policy |
| Low | N3 migration path is disabled and reject-once-safe; `n3_prepare_migration` writes shared frame/message before CAS Ready→Active (two concurrent senders can corrupt each other's fields) if re-enabled | `workspace/kernel/src/ipc/n3.rs:668` | Disabled (`N3_MIGRATION_ENABLED=false`); recv now also fails closed. Must redesign before enabling |
| Low | Audit ring has no consumer/authentication and overwrites oldest entries; `overwritten_count()` added but shell/consumer not updated; IPC/capability denial audit events are sparse in real code | `workspace/kernel/src/audit.rs` | Audit model incomplete vs design; tracked counter added |
| Low | Mailbox abort-safety depends on 16-bit pointer tag counter wrap; kernel-internal trusted use only | `workspace/kernel/src/ipc/mailbox.rs:44` | Acceptable for internal use; note if exposed |
| Low | `MemObject::map` allocates two `Vec`s (`frame_phys_addrs` + clone) per map call; namespace v1 resolve scans all bindings under lock; `ipc/v2` parked-op per-ring count scan is O(n) | `ipc/v2/memobj.rs`, `namespace/mod.rs`, `ipc/v2/async_ops.rs` | Perf opportunities; correctness unaffected. Not changed to keep scope minimal |
| Low | Non-x86_64 AsyncRing reply path uses `AddressSpace::translate_to_handle` (x86_64 uses direct page-table walk); hardware runtime unverified | `ipc/reply.rs:476` | Compile-checked x86_64 only; requires architecture runtime test |

## Verification (actual commands / exits)

Worktree branch `review/perf-sec-ipc-silo`; all commands run in
`/home/etc/src/strat9-os/wt-ipc`.

| Check | Command | Exit | Result |
|---|---|---|---|
| IPC core unit tests | `cargo test --target x86_64-unknown-linux-gnu --all-targets --all-features -p strat9-ipc-core` | 0 | 30 passed, 0 failed |
| Kernel compile | `cargo check --manifest-path workspace/kernel/Cargo.toml --target x86_64-unknown-none` | 0 | 0 errors (19/20 pre-existing warnings) |
| Lock harness | `cargo test --manifest-path workspace/kernel-lock-tests/Cargo.toml` | 0 | 4 passed, 0 failed (rwlock suite; no IPC/silo tests in this crate) |
| L2 focused (baseline attempt) | `cargo test --manifest-path workspace/kernel-l2-tests/Cargo.toml --lib --test kernel_channels --test kernel_pipes --test kernel_n1_semaphores --test kernel_sync_namespace` | 101 | Pre-existing unrelated failure: `workspace/components/syscall` x86_64 host build missing `syscall0..6` (`call` feature enabled by default). Not caused by this review; no source changes to components |
| L2 focused (local workaround) | Temporarily set `strat9-syscall default-features = false` in `workspace/kernel-l2-tests/Cargo.toml` for the run only (reverted; file unchanged), then same focused command | 0 | lib inline 41 passed (includes new `namespace::path_tests`, `ipc::semaphore` tests, lockfree/mailbox/n1), `kernel_channels` 9 passed, `kernel_n1_semaphores` 6 passed, `kernel_pipes` 9 passed, `kernel_sync_namespace` 12 passed; 0 failed |
| L2 full (local workaround) | same temporary dependency feature off; `cargo test --manifest-path workspace/kernel-l2-tests/Cargo.toml` | 101 | Pre-existing unrelated compile failures in `tests/profiling.rs` (`arch::xshim` shim missing) and `tests/kernel_rwlock.rs` (shim lacks flags counters/RwLock); focused IPC/namespace suites above pass |
| Crypto + entropy tests (temporary host harness, reverted) | temporary L2 integration test including `kernel/src/crypto.rs` and `kernel/src/entropy.rs` with stubs; focused cargo test | 0 | 7 passed (crypto unsigned/not-found/trusted-key-fail-closed/offset-overflow, entropy DRBG determinism/distinct/mix + fill_random) |
| Capability tests (temporary host harness, reverted) | temporary L2 integration test including `kernel/src/capability.rs` with stubs | 101 then fixed test | 4 passed, 1 pre-existing failing test `intersection_narrows_to_grant_ceiling` (test expected grant right from ceiling despite request lacking grant); test corrected to attenuation semantics and committed. Not rerun in temp harness after fix (logic verified). |

Note: `kernel-l2-tests` and `kernel-lock-tests` are separate workspaces and
have no tests covering silo/capability/crypto directly; new tests were placed
inside scoped kernel modules (run where the scoped module is mirrored by L2).
Kernel module `#[cfg(test)]` tests for crypto/entropy/capability/silo were
verified by temporary host harness where practical; silo unit tests are
compile-checked by the kernel build and not executed on host.

## Commit log (branch `review/perf-sec-ipc-silo`)

- `4d09a993` fix(ipc-core): reject duplicate moves and tighten notification binding
- `e25a5f11` fix(ipc): close teardown, async wakeup and cross-process copy holes
- `836693fb` fix(namespace): canonicalize paths and reject traversal
- `bd946d69` fix(capability): give forked table copies unique capability ids
- `bb299fad` fix(silo): harden module validation, config edits and grants
- `7499c6d8` fix(crypto): fail closed while ed25519 verification is disabled
- `35803383` fix(entropy): replace predictable extractor with rekeying ChaCha DRBG
- `209b3fb7` fix(audit): track ring overwrites and avoid sequence overflow
- `91cd2c51` fix(capability): make global registration idempotent across create+insert
- `9f8d59dd` fix(entropy): log seed status after releasing DRBG lock
- `4eb5448b` test(capability): align intersection test with attenuation semantics
- `117700a3` fix(silo): enforce namespace lookup policy and freeze sandboxed silos
