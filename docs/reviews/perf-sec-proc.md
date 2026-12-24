# Performance & Security Review — Process, Scheduler, Sync, Async, Logging, Trace, Time

Branch: `review/perf-sec-proc`
Scope: `workspace/kernel/src/process/**`, `sync/**`, `async_io/**`,
`ostd/**`, `profiling/**`, `trace/**`, `log_ring.rs`, `errlog.rs`, `power.rs`,
`debug.rs`, `debug_cfg.rs`, `rtc_math.rs`. Harness follow-up:
`workspace/kernel-l2-tests/src/mirror/sync.rs`,
`workspace/kernel-l2-tests/src/lib.rs` (rwlock/IRQ-flag restoration only).
`Cargo.lock` untouched.

## Module checklist

| Module | Review result | Actions |
| --- | --- | --- |
| `process/scheduler.rs`, `scheduler/core_impl.rs`, `runtime_ops.rs`, `task_ops.rs`, `timer_ops.rs`, `deferred_work.rs` | Wake/deadline races, lost tasks on empty local schedulers, teardown under scheduler lock, interrupt-state bugs in deferred ticks, dead-task blocking/resurrection races, RT budget reset | Fixed (commit `fc285e5c`) |
| `process/scheduler/silo_cpu.rs`, `perf_counters.rs` | Silo accounting/sweep were never wired; arithmetic reviewed | Fixed via deferred-accounting wiring; math reviewed |
| `process/sched_classes/{mod,fair,real_time,nice,idle}.rs` | RT degraded-budget reset, saturating vruntime/runtime arithmetic reviewed | Fixed overflow/RR budget edge |
| `process/{signal,task,thread_ops,kthread,process,timer}.rs` | Signal stack underflow, lost wake on signal, unblockable SIGKILL/SIGSTOP, bootstrap box leak, PID/TID 0 wrap, stack bounds, entry-selector/rflags validation | Fixed (commit `fc285e5c`) |
| `process/{elf,elf_parse}.rs` | SMAP AC leak on error paths, unchecked dynamic/reloc/TLS/RELRO/stack arithmetic, TLS filesz>memsz write, huge BSS copy allocation, unchecked header iterator | Fixed (commit `ed85a930`); IFUNC risk unfixed (below) |
| `process/{abi_layout,demand_paging,fork,mmap,pipe,futex,posix_signal,process_id,scheduler,time,vfs_ops,vfs_stat}_test.rs`, `selftest.rs`, `usertest.rs`, `test.rs` | Test/selftest modules; reviewed for drift, no production paths changed | No changes |
| `sync/{spinlock,rwlock,waitqueue,gen_event,fixed_queue,blocking_mutex,spinlock,guardian,irq,preempt,mod}.rs` | Multi-writer pending flag, try-lock memory ordering, condition-under-lock self-deadlock, Dekker ordering, completion bounds, unwind IRQ restore | Fixed (commits `76c553bd`, `a22c9258`) |
| `async_io/{ring,dispatch,complete,syscall,ops,mod}.rs` | Double free/UAF on ring destroy, user-writable mask OOB read/write, SQ tail loop/backlog DoS, wake inside `cq_lock` deadlock, map output validation order | Fixed (commit `859b7e1d`) |
| `ostd/{task,util,mm,cpu,mod}.rs` | Infinite-recursive `TaskRef::clone`, 64-bit log2 truncation/wrap, address/alignment/VMA bounds overflow | Fixed (commit `3f4e74a5`) |
| `profiling/mod.rs` | Frame-pointer `rbp+8` overflow; switch to explicit x86 `VirtAddr` keeps host harness compiling; raw CR3 read still racy | Overflow fixed + test; CR3 residual |
| `trace/mod.rs` | CPU index bounds check before per-CPU ring indexing | Fixed |
| `log_ring.rs` | Byte ring bounds/overflow reviewed; `TeeWriter::truncated` false positive on exact fit | Fixed (commit `2835d5cd`) |
| `errlog.rs` | Ring indexing, total/dropped accounting, detail offset/size bounds, templating reviewed | No finding; existing L2 tests pass |
| `power.rs` | `how as u32` truncation; ACPI reset/PM1 I/O-port truncation | Fixed (commit `c7c4332d`); unconditional QEMU port residual |
| `debug.rs`, `debug_cfg.rs` | e9/VGA writers bounded, debug switches reviewed | No finding |
| `rtc_math.rs` | `weekday_from_days`/`civil_from_days` overflow; `unix_from_civil` i64 overflow | Fixed with i128/checked math + tests (commit `c7c4332d`) |

## Fixed findings (summary)

| Severity | File:line (pre-fix) | Finding / fix |
| --- | --- | --- |
| Critical | `async_io/ring.rs destroy_ring` | Manual frame free plus `Ring::drop` freed SQ/CQ frames twice; concurrent users could also use-after-free frames. Removed manual free; last `Arc` owns free; destroy still revokes mappings. |
| Critical | `async_io/dispatch.rs`, `complete.rs` | Kernel indexed SQ/CQ arrays using `mask`/`entries` read from user-writable ring header (OOB kernel read/write). Now kernel-owned `Ring::mask()`, masked `sqe_at/cqe_at`, clamped SQ available and CQ drain counts; SQ tail cannot drive unbounded loops. |
| High | `async_io/complete.rs`, `sync/waitqueue.rs` | `push_completion`/`drain_completions` called `wake_all` while holding `cq_lock`, and `wait_until` invoked conditions while holding waiters lock, causing self/ABBA deadlocks (e.g., deferred AHCI completion flush inside `SYS_ASYNC_ENTER`). Wake moved outside locks; wait conditions run outside waiters lock with register/re-check + `wake_pending` protocol. |
| High | `async_io/complete.rs`, `dispatch.rs` | Completion backlog and SQ processing unbounded (unprivileged heap/CPU DoS). Backlog capped at `MAX_IN_FLIGHT`, submission loop gated on in-flight+backlog occupancy, CQ flush bounded. |
| High | `sync/rwlock.rs` | `writer_pending` bool was cleared by the first writer's acquisition/drop while another writer waited, letting readers bypass waiting writers. Replaced with `pending_writers` count; try paths use SeqCst across weakly ordered architectures. |
| High | `process/scheduler/core_impl.rs`, `task_ops.rs` | `wake_pending` was set after dropping `BLOCKED_TASKS`, allowing `block_current_task` to miss a wake and sleep forever; lost tasks when target local scheduler was absent; deadline-clearing on wake could disarm a re-blocking `sleep_current_task_ticks`. Wake flag set under BLOCKED lock, placement falls back to any initialized online CPU, wake no longer clears pending deadlines. |
| High | `process/scheduler/task_ops.rs`, `core_impl.rs` | Reap/forced-kill called resource cleanup and dropped the last task `Arc` while holding `GLOBAL_SCHED_STATE`; blocked-kill held `BLOCKED_TASKS` via an `if let` temporary across finalize and recursively locked it; running-task kill/exit raced suspend/block. Cleanup/Arc drop moved outside scheduler lock, locks scoped, Dead transition serialized, stale blocked entries removed. |
| High | `process/scheduler/task_ops.rs`, `timer_ops.rs` | `check_wake_deadlines` dropped tasks whose CPU slot was uninitialized; suspend/wake race could lose wakeups; deferred work ran scheduler try-locks with IRQs enabled (idle loop), so interval timers/wake deadlines silently never ran. Deferred scheduler work now masked with `with_irqs_disabled`; deadline wakes retry/reinsert; suspend holds BLOCKED across state/insert; `block_current_task` honors Dead. |
| High | `process/signal.rs` | Signal frame placement used unchecked `rsp - frame_size` (underflow/panic/wrong address); SIGKILL/SIGSTOP could be masked by blocked mask; signal delivery only woke already-Blocked tasks (lost wake between state check and block). Checked stack arithmetic, unblockable bits always deliverable, unconditional idempotent wake. |
| High | `process/elf.rs` | SMAP AC flag stayed set when read/write helpers returned early via `?`/errors; unchecked TLS `filesz > memsz` could write beyond TLS mapping; dynamic/reloc tables unbounded allocations; RELRO/boot-stack arithmetic overflow; huge BSS segment allocated a physical-page Vec covering BSS. Added `StacGuard`, bounds/caps, TLS/RELRO/stack checked arithmetic, and copy-only page vector. |
| High | `process/thread_ops.rs`, `kthread.rs` | Thread bootstrap `Box` leaked when silo registration failed; kthread closure leaked if task allocation failed; child entry selectors/rflags unvalidated. Added cleanup, validation, sanitization; kthread leaks only after task creation. |
| High | `ostd/task.rs:180` | `impl Clone for TaskRef` called itself -> stack overflow. Disambiguated to `TaskRef::clone(self)`. |
| Medium | `process/task.rs` | `next_pid`/`next_tid` could yield 0 after u32 wrap; `KernelStack::allocate` accepted 0/huge sizes and overflowed debug checks. Skip 0; bound stack size. |
| Medium | `process/scheduler/deferred_work.rs` | Silo CPU accounting and period sweep were dead code; wired `account_tick` (after releasing LOCAL) and `tick_sweep`. |
| Medium | `process/sched_classes/fair.rs`, `real_time.rs`, `mod.rs` | Unchecked vruntime/runtime arithmetic; RT task whose period elapsed while degraded was picked without budget reset. Saturating arithmetic and reset on pick. |
| Medium | `process/elf_parse.rs` | Direct header byte indexing and unchecked program-header calculation/iterator could panic/OOB on crafted headers. Safe `get`, checked arithmetic, bounded iterator. |
| Medium | `sync/gen_event.rs` | Completion/gen-event Dekker pairs used weaker loads; `complete` indexed slots unchecked. SeqCst pairs and guarded index. |
| Medium | `ostd/util.rs`, `ostd/mm.rs` | `log2_floor` used 32-bit constant on 64-bit usize (underflow/panic); align/add/read/write/VMA arithmetic could overflow or overlap silently. 64-bit bit width, checked/saturating bounds, VMA overlap check. |
| Medium | `power.rs` | `SYS_REBOOT` truncated u64 command to u32; ACPI port addresses truncated to u16 without bounds. Full u64 match and port-width checks. |
| Medium | `rtc_math.rs` | Calendar conversions overflowed for extreme `u64` days/`i64` years; negative-year division used truncation. Saturating/checked i128 math with clamping. |
| Medium | `log_ring.rs` | `TeeWriter::truncated` reported true for exact-capacity capture. Explicit overflow flag. |
| Medium | `profiling/mod.rs` | `cur_rbp + 8` overflow on near-max canonical frame pointer; harness lacked `arch::xshim` path. Checked add and cfg-compatible `VirtAddr` construction. |
| Low | `sync/irq.rs`, `trace/mod.rs` | `with_irqs_disabled` did not restore flags on unwind; trace ring indexed CPU without bound check. RAII flag restore and bounds check. |

## Unfixed / residual findings

| Severity | File:line | Finding | Status / recommendation |
| --- | --- | --- | --- |
| High if untrusted ELFs | `process/elf.rs:call_ifunc_resolver` | `R_X86_64_IRELATIVE` calls a user resolver in Ring 0 unconditionally (feature `unsafe_ifunc_ring0` is not actually gating the call). Documented in source. | Unfixed: policy/feature-gating or disabling IRELATIVE requires ABI/loader decision and could break supplied binaries; recommend gating/removing before untrusted exec. |
| Medium | `process/process.rs:signal_actions`, `process/signal.rs`, `syscall/signal.rs`, `syscall/fork.rs` | `signal_actions` is a `SyncUnsafeCell<[SigActionData;64]>` read/mutated without a lock across CPUs (torn/UB risk during `rt_sigaction`/fork/exec vs delivery). | Unfixed: all mutators live outside assigned scope (`syscall/signal.rs`, `syscall/fork.rs`); would need a process lock field and updates at those call sites. |
| Medium | `profiling/mod.rs:record_from_interrupt` | Reads `Task.process.address_space` Arc via raw `UnsafeCell` pointer in IRQ context while exec can replace it. | Unfixed: IRQ-safe lock extraction conflicts with host harness fake `Process`/`Task` (no lock field); recommend an atomic CR3 cache or try-lock design. |
| Low-Medium | `power.rs:poweroff` | QEMU poweroff port `0x604` is written unconditionally on bare metal as well (legacy behavior). | Preserved to avoid breaking QEMU/TCG; wrap under hypervisor/ACPI detection if bare-metal side effects unacceptable. |
| Low | `async_io` | Shared SQ/CQ bytes are written concurrently by userspace; kernel reads SQE fields as plain Rust references after acquire tail load (protocol-level data race if userspace violates producer contract). | Protocol trust boundary retained; kernel bounds now safe. |
| Low | `process/scheduler` | No host execution harness for scheduler decisions/context switch; verification limited to kernel compile (`default` and `selftest`) and static review. | Add a deterministic host scheduler harness before runtime claims. |
| Low | `process/elf.rs` | `MAX_DYNAMIC_SECTION_BYTES`/`MAX_RELOC_TABLE_BYTES`/`MAX_COPY_RELOC_BYTES` caps may reject pathological but valid images > limits (1 MiB/64 MiB/64 MiB). | Tunable if real images exceed limits; security bound deliberate. |

## Verification (actual commands / exits)

All commands run in `/home/etc/src/strat9-os/wt-proc` on `review/perf-sec-proc`.

| Check | Command | Exit | Result |
| --- | --- | --- | --- |
| L2 full suite | `cargo test --manifest-path workspace/kernel-l2-tests/Cargo.toml` | 0 | All test binaries passed (lib 46, profiling 59, trace 55, errlog, rwlock 8, sync/namespace, etc.; 0 failed) |
| L2 rwlock focused | `cargo test --manifest-path workspace/kernel-l2-tests/Cargo.toml --test kernel_rwlock` | 0 | 8 passed, 0 failed |
| Lock harness | `cargo test --manifest-path workspace/kernel-lock-tests/Cargo.toml` | 0 | 2 inline + 4 rwlock passed, 0 failed |
| Kernel target check | `cargo check --manifest-path workspace/kernel/Cargo.toml --target x86_64-unknown-none` | 0 | 0 errors |
| Kernel selftest features check | `cargo check --manifest-path workspace/kernel/Cargo.toml --target x86_64-unknown-none --features selftest` | 0 | 0 errors |
| s9vm tests (rtc_math) | `cargo test --manifest-path workspace/s9vm-tests/Cargo.toml` | 0 | All suites passed; `s9vm_rtc` 41 passed (3 new rtc_math tests) |
| L2 profiling focused | `cargo test --manifest-path workspace/kernel-l2-tests/Cargo.toml --test profiling` | 0 | 59 passed (new `unwind_rbp_near_address_limit_does_not_overflow`) |
| L2 trace/errlog/sync focused | `cargo test --manifest-path workspace/kernel-l2-tests/Cargo.toml --test trace_ring --test kernel_errlog --test kernel_sync_namespace` | 0 | 55 + errlog + 14 passed |
| L2 lib unit tests | `cargo test --manifest-path workspace/kernel-l2-tests/Cargo.toml --lib` | 0 | 46 passed including new rwlock/waitqueue regression tests |
| ELF fuzz harness | `cargo test --manifest-path tools/elf-fuzz/Cargo.toml` | 101 | Blocked by pre-existing workspace manifest error: `tools/elf-fuzz` is inside root workspace but not a member/excluded; outside scope, no source impact |

## Commits on branch

- `4134f2f8` test(l2): restore rwlock mirror and IRQ flag tracking
- `76c553bd` fix(sync): track pending writers and harden wait/IRQ state
- `859b7e1d` fix(async_io): bound ring metadata and fix completion teardown races
- `a22c9258` fix(sync): evaluate wait conditions outside the waiters lock
- `fc285e5c` fix(process,sched): harden scheduler wake paths and signal/thread lifecycle
- `ed85a930` fix(elf): bound loader metadata and fix SMAP/stack underflow
- `3f4e74a5` fix(ostd): repair TaskRef clone and guard address arithmetic
- `c7c4332d` fix(power,rtc): validate reboot ports and avoid calendar overflow
- `2835d5cd` fix(debug): track log truncation and harden profiling/trace bounds

## Not verified

- No QEMU/kernel runtime boot or SMP stress test was run; scheduler/async/ELF runtime behavior is compile- and review-verified, while host-runnable sync/rtc/profiling/trace/errlog tests pass.
- `tools/elf-fuzz` tests could not be executed due its pre-existing Cargo workspace configuration; `elf_parse` is compiled via kernel check.
- `log_ring` and `gen_event` inline tests are not included by existing host harnesses; modules compile via kernel check (and `log_ring` test source was not executed).
- No riscv64 kernel cross-check was run.
