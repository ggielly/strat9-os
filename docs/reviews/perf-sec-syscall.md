# Performance & Security Review — Syscall Boundary, Privilege, Linux/musl Compatibility

Branch: `review/perf-sec-syscall`
Worktree: `src/strat9-os/wt-syscall`
Date: 2026-12-24 (review baseline `cd1f63c9`)
Commits: `55b05a87` (kernel syscall/privilege fixes), `5ba9ae4f` (musl-compat + syscall wrappers), this document.

## Scope & method

Reviewed real implementation under:

- `workspace/kernel/src/syscall/**`
- `workspace/components/syscall/**`
- `workspace/components/musl-compat/**`
- `workspace/kernel/src/privilege.rs` (new in remote main)
- `workspace/kernel/src/lib.rs` (verified export only; no change needed)
- `workspace/components/syscall/src/arch/x86_64.rs`, `riscv64.rs`, `arch/mod.rs` (remote main raw syscall restoration)
- related callers/delivery paths read-only for verification (`kernel/src/process/signal.rs`, `process/task.rs`, `vfs/mod.rs`, `capability.rs`, `silo/mod.rs`)

Method: dispatch table + ABI argument-width review, user-copy/side-effect ordering, integer-overflow checks, capability/privilege checks, mutation-vs-validation order, lock-order review, futex state/keying, musl ABI conversion review, focused host tests and L2/kernel checks. No `Cargo.lock` change.

## Module checklist

| Module | Reviewed | Outcome |
|---|---|---|
| `kernel/src/syscall/mod.rs` | `SyscallFrame` layout, exports | Added canonical-address helper for x86_64 raw pointer sanitization |
| `kernel/src/syscall/dispatcher.rs` | dispatch index, arg widths, handle ops, wait_many, uname/signal mask, VFS wrappers, getdents | Fixed `FSTATAT` arg bug, missing `*at`/fsync routes, fd/flags truncations, wait_many cap enforcement + copy checks, wait error hang, sigprocmask validation order, getdents offset streaming |
| `kernel/src/syscall/error.rs` | negative errno encoding, From impls | Verified ABI; added 2 regression tests |
| `kernel/src/syscall/signal.rs` | sigaction/altstack/suspend/timedwait/kill/tgkill hooks/getitimer/sigreturn | Fixed OOB index, IOPL/NT/VM/IRET sanitization, pending-signal hang, kill overflow, unwrap panic, timer clock, copy checks |
| `kernel/src/syscall/process.rs` | threads, creds, pgid/sid, arch_prctl, exit_group, tgkill | Fixed GS MSR corruption/kernel leak, FS canonical check, tgkill permission, thread_exit sign extension, join/copy ordering, pid truncation |
| `kernel/src/syscall/exec.rs` | path/argv/env copy, ELF load, stack build, cleanup, switch | Fixed short-path EFAULT, stack push bounds, canary transaction, overflow checks, argv string limits |
| `kernel/src/syscall/fork.rs` | COW clone, child context, inherited state, COW fault | Fixed child canary/FS-base inheritance; shared COW resolve helper |
| `kernel/src/syscall/wait.rs` | waitpid/wait/COW user writes | Prevalidate status buffers before reap, mixed COW range fix, checked copies |
| `kernel/src/syscall/futex.rs` | hash/queues/wait/wake/requeue/wake_op opcodes | Process-scoped key, leak cleanup on all error paths, alignment checks, signal interrupt, copy guard |
| `kernel/src/syscall/mmap.rs` | mmap/munmap/mremap/mprotect/brk/mem_region | Checked align/range, MAP_HUGETLB/fixed flag fixes, map-before-output leak fixes, copy checks |
| `kernel/src/syscall/poll.rs` | poll/ppoll | Rewritten: real fd readiness, timeout sleep/interrupt, user copy checks, ppoll timespec |
| `kernel/src/syscall/time.rs` | clock_gettime/nanosleep/clock_nanosleep | Flag validation; reviewed deadline/wake logic |
| `kernel/src/syscall/random.rs` | getrandom | Linux zero-length/null semantics, copy check |
| `kernel/src/syscall/robust_list.rs` | set/get/cleanup | Length validation, permission check, overflow/alignment checks, per-tgid wake, copy checks |
| `kernel/src/syscall/ipc_port.rs` | port create/send/recv/call/reply/connect/bind/unbind | Copy-result checks; reviewed capability transfer/authorization |
| `kernel/src/syscall/ipc_v2.rs` | ep/mint/send/call/recv/reply/notif/ns/memobj | Flag/rights truncation fixes, prevalidation before reply/notif consumption, copy checks |
| `kernel/src/syscall/ipc_ring.rs` | create/map | Validate output pointer before mapping, copy check |
| `kernel/src/syscall/chan.rs` | create/send/recv/try/close | Fixed channel destroy leak on close, guarded quota release, copy checks |
| `kernel/src/syscall/semaphore.rs` | create/wait/trywait/post/close | Reviewed permission and error mapping; no new high issue |
| `kernel/src/syscall/net.rs` | nic cap helpers, legacy and queue paths | Prevalidate RX buffers before dequeue, copy checks, queue-map leak/order fix, batch bounds |
| `kernel/src/syscall/transport.rs` | create/send/recv/close/info | Arg-width/flag validation, type-checked close, copy checks |
| `kernel/src/syscall/volume.rs` | volume read/write/info | Validate user output before disk read, copy checks, log spam reduced |
| `kernel/src/syscall/iommu.rs` | info/domain/map/batch/translation/MSI/fault | Capability read/write enforcement, fault/MSI output prevalidation, copy checks |
| `kernel/src/syscall/pci.rs` | enum/read/write/rescan | Criteria flags/copy validation, address copy check, output copy check |
| `kernel/src/syscall/vmm.rs` | worlds/vcpus/console/loaders/lists | Reviewed bounds and copy helpers; no new high issue found |
| `kernel/src/syscall/debug.rs` | debug log | Copy-count check |
| `kernel/src/syscall/trace.rs` | trace ctl/read | Admin gate and copy checks verified |
| `kernel/src/syscall/sched.rs` | policy/affinity/info | Ceiling/sign-extension checks verified; copy checked |
| `kernel/src/syscall/fcntl.rs` | fd flags/dup/getfl/setfl | fd width checked; reviewed flag truncation |
| `kernel/src/syscall/numbers.rs` | ABI re-export | No issue |
| `kernel/src/privilege.rs` | 256-bit sets, hierarchy closure, validate/raise/lower/revoke/restrict_limit/exec | Fixed non-transactional/invalid `restrict_limit` reduction; 2 tests added |
| `components/syscall/src/lib.rs` | userspace wrappers | Fixed `openat` ignoring dirfd, `handle_dup` missing rights, async syscall arg counts, implemented fchmod/fsync/ftruncate/unlinkat, fixed arg bugs |
| `components/syscall/src/arch/mod.rs` | arch exports | Added missing riscv64 module/export |
| `components/syscall/src/arch/x86_64.rs` | raw syscall0..6 | Verified rax→a4/r10/a5/r8/a6/r9 mapping; `demux`; no stack/ABI change |
| `components/syscall/src/arch/riscv64.rs` | raw ecall0..6, register structs | Verified a7/a0..a5 mapping; layout tests pinned |
| `components/syscall/src/{error,flag,number,data,io,schemev2,sigabi,dirent}.rs` | errno demux, POSIX flag translation, wire structs | Verified; golden tests green |
| `components/syscall/tests/*` | dirent wire + error/flags golden tests | Pass (11 + 8) |
| `musl-compat/src/lib.rs` | syscall translator, raw helpers | Restored orphaned shim modules; fixed path/stat/sigaltstack/futex/tkill/getdents/ppoll mapping; 6 new tests |
| `musl-compat/src/errno.rs` | shim errno constants | Added `ENAMETOOLONG` |
| `musl-compat/src/socket.rs` | /net socket shim (3921 lines) | Wired into crate (was orphaned); socket fstat now emits Linux `struct stat` (144 B), tests updated |
| `musl-compat/src/poll.rs` | poll/ppoll/pselect6 shim | Wired into crate; socket timeout/poll emulation + tests pass |
| `musl-compat/src/netpath.rs` | /net paths | Wired; tests pass |
| `musl-compat/src/sockaddr.rs` | sockaddr parse/format | Wired; tests pass |

## Findings

### Fixed

| Sev | Finding | Location | Fix |
|---|---|---|---|
| Critical | `SYS_SIGACTION` validated `signum as u32` but indexed the 64-entry action array with raw `signum as usize`: `1<<32+9` passed validation and wrote out of bounds in kernel memory | `kernel/src/syscall/signal.rs:37` | Validate full width with `u32::try_from` + `Signal::from_u32`, index by validated `signal.as_u32()`, copy new act before writing old |
| Critical | `ARCH_SET_GS`/`ARCH_GET_GS` wrote/read `MSR_GS_BASE` while kernel GS is active: corrupted SWAPGS state and leaked kernel per-CPU base | `kernel/src/syscall/process.rs:294` | Reject GS ops (`NotSupported`); validate FS canonical (WRMSR #GP); check GET_FS copy |
| Critical | `SYS_RT_SIGRETURN` restored attacker rflags/RIP/RSP directly into IRET: IOPL=3 grants ring-3 port I/O; NT/VM/reserved bits or non-canonical RIP can #GP in ring 0; RISC-V restored arbitrary `sstatus` (SPP/SUM/MXR) | `kernel/src/syscall/signal.rs:555` | Canonical RIP/RSP check, mask to user flags with IF forced and IOPL/NT/VM/RF cleared; RISC-V clears SPP/SUM/MXR and forces SPIE=1 |
| High | `SYS_TGKILL` had no kill permission check and truncated tgid/tid/signum; `SYS_KILL` negative/large pid overflow/truncation | `kernel/src/syscall/process.rs:378`, `signal.rs` kill paths | Reject high bits, resolve tid index, verify `tgid` and uid/euid permission; checked pid/pgid conversion |
| High | `SYS_HANDLE_WAIT_MANY` bypassed silo capability policy (`enforce_cap_for_current_task`) for v1 handles | `kernel/src/syscall/dispatcher.rs:993` | Enforce same policy as `SYS_HANDLE_WAIT`; also check read/write copy counts and checked address arithmetic |
| High | Futex table keyed only by virtual address: processes/thread-groups shared wait queues; waits/requeues from unrelated processes could wake/inject each other | `kernel/src/syscall/futex.rs:440` | Key entries/hash by `(tgid, addr)`; cleanup/wake paths use owner tgid; robust-list cleanup wakes dying task's tgid |
| High | Futex wait/requeue/cmp/wake_op left newly-allocated empty queues on early errors (EFAULT/EAGAIN/ENOSPC), filling 8192 global slots permanently | `kernel/src/syscall/futex.rs` | GC empty queue on every error path; defer authoritative mismatch return until both queues GC'd |
| High | `SYS_GET_ROBUST_LIST` allowed any task to read another process's robust-list pointer/len; `SYS_SET_ROBUST_LIST` accepted arbitrary len/pointer; cleanup used unchecked `entry+offset` and ignored copy failures | `kernel/src/syscall/robust_list.rs:59,89` | Require len==24 and readable head; pid width/uid permission check; checked futex address + alignment; check copies; read u32 in one validated `read_val` |
| High | `SYS_SIGSUSPEND` slept forever if a deliverable signal was already pending; `SIGPENDING`/copy failures ignored | `kernel/src/syscall/signal.rs:253` | Validate/read mask first, check pending before/after block loop, checked copy |
| High | `musl-compat` path syscalls used Linux signatures against native length-prefixed ABI (`open`/`openat`/`stat`/`chdir`/`mkdir`/`rename`/`link`/`symlink`/`readlink`/`access`/`unlink` etc. passed flags or pointers as `path_len`); socket/poll/stat/sigaltstack shim modules were orphaned after merge | `components/musl-compat/src/lib.rs:636` | Added C-string length/marshalling, correct 2-path/5-6 arg layouts, normalize absolute paths dirfd, O_CLOEXEC/F_DUPFD_CLOEXEC; restored `mod` wiring and dispatcher socket/poll/epoll routing |
| High | Kernel `FileStat` (112 B) was returned directly to musl, whose x86_64 `struct stat` is 144 B with different field order; socket fstat wrote a hybrid buffer | `components/musl-compat/src/lib.rs:359`, `socket.rs:3588` | Translate FileStat → Linux struct stat for fstat/stat/fstatat; socket fstat fills Linux layout; tests pin offsets |
| High | Kernel `SYS_GETDENTS` returned all entries every call (no offset advance); musl expected `linux_dirent64` | `kernel/src/syscall/dispatcher.rs:1415`, `components/musl-compat/src/lib.rs:513` | Native getdents now tracks/advances fd byte offset; musl shim translates to `linux_dirent64` and rewinds unread native bytes on buffer overflow |
| High | `SYS_CHAN_CLOSE` never destroyed a channel: creator cap has `revoke=false`, old code called `revoke_capability` again instead of `release_capability`; quota release could underflow/debug-assert (fork child/duplicate caps) | `kernel/src/syscall/chan.rs:226` | Always run `release_capability` last-reference destroy; release quota only when last global handle closes and local reservation exists |
| High | `SYS_WAITPID`/`SYS_WAIT` reaped child before validating status pointer; invalid pointer lost child status; mixed writable+COW range failed on non-COW pages | `kernel/src/syscall/wait.rs:226,284` | Prevalidate output (resolve COW if needed) before reap; skip non-COW pages during range resolve and revalidate |
| High | `execve` required full 4096-byte mapped path (failing valid paths near page end), unchecked stack pushes could write guard page/wrap, committed canary before fallible stack setup, argv pointer arithmetic overflow | `kernel/src/syscall/exec.rs:96` | Read path page-by-page to NUL; checked stack bounds helper; commit canary after setup; checked pointer offsets |
| High | `fork` child reset stack canary and TLS FS base to 0 despite shared COW address space | `kernel/src/syscall/fork.rs:411` | Inherit parent canary/addr and `user_fs_base` |
| Medium | `mmap`/`munmap`/`mremap`/`mprotect`/`brk` page alignment wrapped near `u64::MAX`, `saturating_add` accepted overflowed ranges; MAP_HUGETLB used non-Linux bit, MAP_FIXED_NOREPLACE alone ignored; output-validating memory map mapped before EFAULT | `kernel/src/syscall/mmap.rs:266` | Checked alignment/end-range everywhere; Linux MAP_HUGETLB + common hint flags, both fixed flags EINVAL, NOREPLACE fixed semantics; validate out_ptr before map |
| Medium | `poll` ignored timeout and only echoed requested events for any open fd; output copy failures ignored; `SYS_PPOLL` forced timeout 0 | `kernel/src/syscall/poll.rs:138` | Real `OpenFile::poll` mapping with placeholder fallback; blocking/timeout loop with signal interruption; ppoll Timespec conversion; copy checks |
| Medium | Dispatcher passed arg5 instead of arg4 to `sys_fstatat` (statbuf was flags), truncated fd/u32 flags/clock ids/options, missing `SYS_UNLINKAT/MKDIRAT/RENAMEAT/READLINKAT/FSYNC/FDATASYNC`; `SYS_HANDLE_DUPLICATE` rights truncation | `kernel/src/syscall/dispatcher.rs` | Correct statbuf arg, explicit u32/i32 narrowing, `fd32` helper, added routes (AT_FDCWD) and fsync/fdatasync, rights validation |
| Medium | `wait_for_ready` ignored non-EAGAIN probe errors, hanging forever on bad handle/denied permission | `kernel/src/syscall/dispatcher.rs:910` | Return final errors immediately; retry only `Again` |
| Medium | `SYS_SIGPROCMASK` wrote old mask before validating `how`/new pointer; invalid `how` accepted when set_ptr was 0; `SIGTIMEDWAIT` panicked on bit 63 via `unwrap()` | `kernel/src/syscall/signal.rs`, `dispatcher.rs:1287` | Validate how + both buffers first; return EINVAL; atomic consume checked via `try_consume` |
| Medium | `sys_getitimer` used fixed time 0; `SIGALTSTACK` accepted unknown flags/empty stack; `RANDOM` rejected len=0 and returned EINVAL for null instead of EFAULT | `kernel/src/syscall/signal.rs:451`, `random.rs:54` | Current monotonic time; validate flags/non-empty; Linux getrandom len0/null semantics; output copy checks |
| Medium | Thread exit rejected sign-extended codes (e.g. -1) with EINVAL, looping forever in libc; thread create accepted non-canonical TLS base for FS MSR; thread join wrote status after reaping | `kernel/src/syscall/process.rs:58,83,108` | Truncate exit code to i32, canonical TLS check, prevalidate status pointer + copy check |
| Medium | `ioctl`/IOMMU domain handles only checked DmaRights; read-only delegated domain could map/destroy/control; fault/msi output validation occurred after state mutation | `kernel/src/syscall/iommu.rs` | Require handle read (+write for map/unmap/control/destroy), prevalidate output before popping fault/allocating MSI, check copies |
| Medium | Network/volume/IPC output copies were ignored (TOCTOU returned success with stale data); net RX consumed packets before validating user buffer; queue map mapped before output validation; V2 flags/rights truncated; notif wait consumed bits before output validation; reply_recv consumed reply before validating recv args | `kernel/src/syscall/net.rs`, `volume.rs`, `ipc_port.rs`, `ipc_v2.rs`, `ipc_ring.rs`, `transport.rs`, `pci.rs`, `debug.rs` | Validate before side effects; check every copy count; explicit narrowing; prevalidate reply_recv/notif/ioctl outputs |
| Medium | `PrivilegeState::restrict_limit` narrowed a parent limit to a child and left `effective` orphaned / state invalid, mutating before validation | `kernel/src/privilege.rs:672` | Transactional closure-intersection reduction then validate; 2 regression tests |
| Medium | musl `futex` argument order for REQUEUE/CMP_REQUEUE was swapped/wrong, timeout pointer passed as nanoseconds, tkill passed wrong arity, `sigaltstack` layout/flags mismatched Linux, `stat`/`fstat` layout mismatched, `clock_getres` left output uninitialized | `components/musl-compat/src/lib.rs` | Correct Linux→native mappings, timespec→ns, tkill via current tgid→tgkill, stack_t translation, stat translation, clock_getres writes 1 ns |
| Medium | `components/syscall`: `openat` called `SYS_OPEN` ignoring dirfd, `handle_dup` missed rights arg, async setup/destroy/cancel missed zero args, stubs for implemented syscalls, riscv64 arch module not exported | `components/syscall/src/lib.rs`, `arch/mod.rs` | Use `SYS_OPENAT` with dirfd, pass `RIGHTS_SAME`, correct arg counts, implement fchmod/fsync/ftruncate/unlinkat, export riscv64 raw wrappers |
| Low | `handle_close`/v2 duplicate/errno docs; `SYS_HANDLE_WAIT_MANY` copy result; `SYS_UNAME`/handle_info copy; `SYS_SIGACTION` old-action partial write ordering | `kernel/src/syscall/dispatcher.rs`, `signal.rs` | Explicit copy checks and ordering; added error ABI tests |

### Unfixed / residual risk

| Sev | Finding | Location | Status / reason |
|---|---|---|---|
| High | Per-task `user_fs_base` is stored but never reloaded on context switch; `wrmsr(FS_BASE)` only happens in `arch_prctl`/exec. Switching tasks/threads leaves the previous task's TLS base active. | `kernel/src/process/task.rs:387`, `:1469`; `syscall/process.rs:294` | Out of listed edit scope (scheduler/task context code). Needs `wrmsr(FS_BASE, next.user_fs_base)` on every context switch (and riscv `tp` restore) with tests. |
| High | Signal delivery ignores `task.signal_stack` (sigaltstack is accepted but never used), and writes the signal frame at `(user_rsp - frame_size) & !0xF` without reserving the 128-byte x86 red zone or checking `user_rsp >= frame_size` before subtraction. | `kernel/src/process/signal.rs:666`, `:700`; `syscall/signal.rs` | Out of listed edit scope (`process/signal.rs`). Risk: user red-zone corruption on signals, underflow on tiny RSP (debug panic/DoS). |
| Medium | `privilege.rs` is not integrated with `Process`/syscall authorization; action privilege sets (raw I/O, mount, time, etc.) are never consulted; silo/capability checks remain the only policy. | `kernel/src/privilege.rs`; no callers outside module | Architectural integration work; left as pure reviewed module with fixed state transitions. |
| Medium | `SIGTIMEDWAIT` ignores timeout/siginfo and returns EINTR immediately; `SIGQUEUE` discards sigval; kernel signal model supports only signals 1..31. | `kernel/src/syscall/signal.rs:294,341` | Requires signal waitqueue/timer + siginfo storage; not a minimal safe fix. |
| Medium | `signal_actions` and `signal_stack` are mutated through `SyncUnsafeCell` without a lock from multiple threads (`sys_sigaction`, `sys_sigaltstack`) while delivery reads them. | `kernel/src/syscall/signal.rs:43,75`; `process/signal.rs` | Data race; needs process-wide signal lock or RCU; delivery path outside scope. |
| Medium | `SYS_HANDLE_GRANT` trusts a caller-supplied PID with no silo-policy/incarnation check; `SYS_IPC_BIND_PORT` special-cases `/net` and `/srv/strate-*` takeover (noted previously). | `kernel/src/syscall/dispatcher.rs:1066`, `ipc_port.rs` | Capability grant model / namespace policy redesign; prior IPC review left unfixed. |
| Medium | `SYS_IPC_CREATE_PORT` reserves channel quota (`try_reserve(1)`) but no close path releases it; port creation/destruction leaks quota until process exit. | `kernel/src/syscall/ipc_port.rs:47` | Shared `IpcQuota` ownership lacks per-resource creator tracking; fixed channel close leak but full quota redesign is outside scope. |
| Medium | Futex `atomic_fetch_update_u32` validates the user range then performs raw atomics outside `USER_COPY_LOCK` (only `UserAccessGuard` added); concurrent `munmap` can invalidate mapping between validation and access. Shared futex across processes (MAP_SHARED) is not supported because key is `tgid` not address-space object; global 8192-entry capacity remains. | `kernel/src/syscall/futex.rs` (`atomic_fetch_update_u32`, bucket table) | Fix requires a `UserSlice` atomic helper under `USER_COPY_LOCK` (`memory/userslice.rs`, outside scope) and mm-based keying. |
| Medium | `SYS_NET_EVENT_WAIT` starts each call with `seen=0`, so a queue whose event sequence is non-zero reports ready forever; `SYS_NET_IRQ_BIND` stores an unvalidated port handle (consumer absent today). | `kernel/src/syscall/net.rs:545,767` | Needs per-queue/per-task cursor or event-generation design; validation depends on planned port notification consumer. |
| Medium | musl `statx` only answers socket fds with AT_EMPTY_PATH (non-socket ENOSYS); non-socket `readv`/`writev` return ENOSYS; `clone` reaches direct user writes for `ptid`/`ctid` without fault recovery; shim generally cannot probe bogus non-null pointers (documented). | `components/musl-compat/src/lib.rs:636` dispatcher, `socket.rs` module docs | Documented shim limitation; would need kernel-assisted copy or sigsetjmp fault handling in libc. |
| Medium | `SYS_MUNMAP` returns EINVAL when the range has no mapping, while the doc comment promises POSIX silent ignore; `SYS_SETUID/SETGID` simplified saved-uid semantics. | `kernel/src/syscall/mmap.rs:522`, `process.rs:214` | Depends on `AddressSpace::unmap_range` error convention (outside scope) / credential model. |
| Low | Userspace `call::mprotect` passes `MapFlags` bits where kernel expects `PROT_*`; `call::futex` CMP_REQUEUE always passes expected=0; native `sigaction`/`sigaltstack` custom struct layouts differ from Linux (translated in musl shim). | `components/syscall/src/lib.rs` | Existing API/wire contracts; preserved for compatibility, documented here. |
| Low | Kernel `SyscallError` enum covers only a subset of Linux errno names (others flow through `Error::Unknown(errno)` → raw errno preserved by musl). | `kernel/src/syscall/error.rs` | Golden errno tests green; adding variants is ABI-surface expansion, not required. |
| Note | Full `kernel-l2-tests` run fails to compile two pre-existing unrelated targets (`kernel_rwlock`, `profiling`: missing `sync::RwLock` / `arch::xshim` in the L2 mirror); all syscall/privilege/errlog/vfs/pipe/channel/semaphore/scheme/namespace/trace/percpu/meminfo/volmgr targets and `--lib` pass. | `workspace/kernel-l2-tests` | Pre-existing harness gaps, not introduced by this branch. |

## Tests & checks (actual commands and exits)

All run from worktree `/home/etc/src/strat9-os/wt-syscall`; build artifacts were removed afterwards to free disk (no source effect).

| Command | Exit | Result |
|---|---|---|
| `cargo test --target x86_64-unknown-linux-gnu --all-targets --all-features -p strat9-syscall -p musl-compat` | 0 | musl-compat 48 passed (6 new lib tests + 42 shim tests); strat9-syscall lib 0, `dirent_wire` 11 passed, `error_and_flags` 8 passed |
| `cargo check --target x86_64-unknown-linux-gnu --all-targets --all-features -p strat9-syscall -p musl-compat` | 0 | clean (no new warnings in reviewed files) |
| `cargo check --manifest-path workspace/kernel/Cargo.toml --target x86_64-unknown-none` | 0 | kernel check passes; 20 pre-existing warnings in unrelated files |
| `cargo test --manifest-path workspace/kernel-l2-tests/Cargo.toml --lib` | 0 | 43 passed (includes 2 new `SyscallError` ABI tests) |
| `cargo test --manifest-path workspace/kernel-l2-tests/Cargo.toml --test kernel_privilege` | 0 | 23 passed (includes 2 new `restrict_limit` regression tests) |
| `cargo test --manifest-path workspace/kernel-l2-tests/Cargo.toml --test kernel_errlog` | 0 | 13 passed |
| `cargo test --manifest-path workspace/kernel-l2-tests/Cargo.toml --test kernel_vfs_fd` | 0 | 14 passed |
| `cargo test --manifest-path workspace/kernel-l2-tests/Cargo.toml --test kernel_pipes` | 0 | 11 passed |
| `cargo test --manifest-path workspace/kernel-l2-tests/Cargo.toml --test kernel_channels` | 0 | 9 passed |
| `cargo test --manifest-path workspace/kernel-l2-tests/Cargo.toml --test kernel_n1_semaphores` | 0 | 6 passed |
| `cargo test --manifest-path workspace/kernel-l2-tests/Cargo.toml --test kernel_vfs_scheme` | 0 | 7 passed |
| `cargo test --manifest-path workspace/kernel-l2-tests/Cargo.toml --test kernel_sync_namespace` | 0 | 12 passed |
| `cargo test --manifest-path workspace/kernel-l2-tests/Cargo.toml --test trace_ring` | 0 | 55 passed |
| `cargo test --manifest-path workspace/kernel-l2-tests/Cargo.toml --test percpu_registry` | 0 | 51 passed |
| `cargo test --manifest-path workspace/kernel-l2-tests/Cargo.toml --test kernel_meminfo` | 0 | 5 passed |
| `cargo test --manifest-path workspace/kernel-l2-tests/Cargo.toml --test kernel_volmgr` | 0 | 20 passed |
| `cargo test --manifest-path workspace/kernel-l2-tests/Cargo.toml --test kernel_rwlock` | 101 | Pre-existing compile error in L2 mirror (`sync::RwLock`, flag shims missing); unrelated |
| `cargo test --manifest-path workspace/kernel-l2-tests/Cargo.toml --test profiling` | 101 | Pre-existing compile error in L2 mirror (`arch::xshim` missing); unrelated |
| `cargo test --manifest-path workspace/kernel-l2-tests/Cargo.toml` (full) | 101 | Fails only on the two pre-existing unrelated targets above |
| `cargo test --manifest-path workspace/kernel-lock-tests/Cargo.toml` | 0 | 4 passed |
| `git diff --check` | 0 | clean |

No edits to `Cargo.lock`; no edits outside the listed scope except this review document (added with `git add -f` because `docs/` is ignored).
