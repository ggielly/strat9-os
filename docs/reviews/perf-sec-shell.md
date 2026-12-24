# Performance & Security Review — Chevron Shell, Component Init, Kernel Glue

Branch: `review/perf-sec-shell`
Worktree: `/home/etc/src/strat9-os/wt-shell`
Baseline: `a3e59c87` (merged boot/IPC/drivers + errlog/privilege)
Commits: `aaf643d0`, `8004685a`, `b0bce8f8`, `cfb60ca7`, this doc commit.

## Scope reviewed

- `workspace/kernel/src/shell/**`
  - Core: `mod.rs`, `parser.rs`, `scripting.rs`, `output.rs`, `pure.rs` (new), `vga_input.rs`, `mouse.rs`
  - Dispatch: `commands/mod.rs`
  - Commands: `commands/help/**`, `commands/gfx/**`, `commands/hw/**`, `commands/mem/**`,
    `commands/net/**`, `commands/proc/**`, `commands/ps/**`, `commands/screendiff.rs`,
    `commands/sys/**`, `commands/timer/**`, `commands/top/**`, `commands/util/**`,
    `commands/vfs/**`, `commands/vm.rs`, `commands/vmtop.rs`
- `workspace/kernel/src/lib.rs`
- `workspace/kernel/src/components.rs`
- `workspace/kernel/src/main.rs`
- `workspace/kernel/libs/component/**`
- `workspace/kernel/libs/component-macro/**`
- Added host mirror test `workspace/kernel-l2-tests/tests/shell_core.rs` (outside production scope,
  explicitly required for host-testable shell regressions).

## Module checklist

| Module | Reviewed | Outcome |
|---|---|---|
| `shell/mod.rs` | editor, history, line parsing/execution, pipes, redirects, tab completion | Fixed script step DoS, Unicode panic in common prefix, history `expect` panics, capture/input bounds, stdin/redirect partial writes and errors, cursor/word bounds, relative path completion, VGA gating |
| `shell/parser.rs` | lexer, quoting/escapes, assignments, pipelines, stage cap | Bounds and quote handling verified; fixed Unicode assignment test; added parser mirror tests (baseline test assertion bug fixed) |
| `shell/scripting.rs` | variable store/resolution, control constructs, recursion depth | Parse depth/stage caps verified; execution budget enforced by `mod.rs`; no new issue |
| `shell/output.rs` | capture/pipe buffers, formatting, prompt/text output | Bounded 4 MiB capture with truncation flag/warning; lock-free capture check; `print_text/char/prompt` gated on `kernel_fb_allowed` |
| `shell/pure.rs` (new) | pure env/count/host/hex/NTP/UTF-8 helpers | Added for host-testable validation; unit tests included |
| `shell/vga_input.rs`, `shell/mouse.rs` | SPSC mouse ring, turn batching, renderer state | Ring bounds/ordering verified; saturating wheel deltas; no leak/race found |
| `commands/mod.rs` | command table, registration, lookup | Static BTreeMap, unique names, no bounds issue |
| `commands/vfs/mod.rs` | CWD normalize/resolve, ls/cat/stat/mkdir/touch/rm/write/cp/mv/mount/umount/df | Streaming cp, write truncate/full-write/error propagation, no mv source delete on failed copy, same-file cp guard, safe format/mode and shared RTC date formatter, read clamp |
| `commands/util/mod.rs` | dmesg ring, echo, whoami, grep | Strict positive counts, UTF-8-safe klog truncation, bounded grep read, lossy per-line UTF-8, single-buffer echo |
| `commands/util/env.rs` | shell env, setenv/unsetenv | POSIX grammar, empty/computed key rejection, lock snapshot before printing, target arch value |
| `commands/util/audit.rs` | audit listing/count | Strict positive count, TIMER_HZ based formatting |
| `commands/util/ntpdate.rs` | NTP request/reply/clock set | Validated hostname, full NTP packet validation, interrupt polling, timeout/error closes, full writes |
| `commands/util/watch.rs` | periodic command execution | Direct token dispatch (no re-parse/injection), registry reuse, saturating interval, sleep instead of spin |
| `commands/util/date.rs`, `uptime.rs`, `echo.rs`, `dmesg.rs`, `grep.rs`, `whoami.rs` | wrappers/date/RTC plausibility | Reviewed; no issue |
| `commands/util/selftest.rs` | orphaned selftest file | Not compiled (`process/selftest.rs` explicitly skips); references removed helpers; left as-is (low, unfixed) |
| `commands/net/mod.rs` | ELF launch, ping, ifconfig, net route, sleep | Hostname/IPv4/CIDR validation preserved; sleep uses TIMER_HZ; read helper bounded |
| `commands/net/telnet.rs` | interactive TCP/HTTP client | Full writes, interrupt idle timeout scaled by TIMER_HZ, read length clamp |
| `commands/net/nslookup.rs` | DNS lookup | Hostname validation before scheme path interpolation; read length clamps |
| `commands/net/ifconfig.rs`, `netcmd.rs`, `ping_userspace.rs` | wrappers | Reviewed; no issue |
| `commands/sys/mod.rs` | silo/strate config/lifecycle, version, cpuinfo, reboot, trace, test launches, wasm-run, health, clear | Fixed fd leaks on error, silo log Hz, wasm path truncation/wait timeout, bounds/arguments; TOML escaping residual |
| `commands/sys/frame_meta.rs` | frame metadata command | Fixed off-by-one argv bug and strict hex validation |
| `commands/sys/heap.rs` | allocator diagnostics/stress tests | Bounds/caps and unsafe allocator ownership verified; no bug found |
| `commands/sys/scheduler.rs` | scheduler debug/class/policy/metrics/dump | Fixed array iteration bounded by MAX_CPUS; argument parsing verified |
| `commands/sys/s9vm.rs` | s9vm status/phases/timing/selftest | Argument and phase handling verified; no bounds panic |
| `commands/sys/crypto.rs`, `profile.rs`, `health.rs`, `silo_attach.rs`, `silo_limit.rs`, `test_gui.rs`, `shutdown.rs` | misc sys commands | Added interrupt poll and SAFETY comments; reviewed fd/args/formatting |
| `commands/sys/clear.rs`, `cpuinfo.rs`, `reboot.rs`, `silo.rs`, `silos.rs`, `strate.rs`, `test_*.rs`, `trace.rs`, `version.rs`, `wasm_run.rs` | wrappers | Checked all wrapper targets/arg conventions |
| `commands/vmtop.rs`, `commands/top/mod.rs`, `commands/top/ratatui_backend.rs` | VM/system TUI monitors | TUI guard restore, layouts/table bounds, refresh/input loops verified; no panic found |
| `commands/gfx/mod.rs`, `commands/mem/mod.rs`, `commands/hw/mod.rs`, `commands/ps/mod.rs`, `commands/proc/mod.rs`, `commands/timer/mod.rs`, `commands/help/mod.rs`, `commands/screendiff.rs`, `commands/vm.rs` | graphics/memory/hw/process/help/diff/vm | Memory bounds/format helpers verified; `vm.rs` bounded scheme read, lossy UTF-8, full writes; `kill` authorization remains residual |
| `kernel/src/lib.rs` | boot entry, boot args, components calls, APIC/SMP glue, framebuffer | Replaced `static mut BOOT_ARGS` with `AtomicPtr`; bounded pixel mask shifts; reviewed boot init ordering/bounds |
| `kernel/src/components.rs` | bootstrap/kthread/hardware/process declarations | Removed duplicate storage/nic/timer probing already done by `pci_init`; dependency graph verified |
| `kernel/src/main.rs` | entry trampoline | Reviewed; thin DTB handoff, no issue |
| `kernel/libs/component/src/lib.rs` | component entry, linker section scan, topological plan/init, metadata macro | Validated section bounds/alignment/empty section; pure `plan_stage`; duplicate/self/later-stage dependencies rejected; first init failure returned; host tests added |
| `kernel/libs/component-macro/src/lib.rs`, `build.rs` | proc-macro args/expansion, TOML parser, build validation | Fixed bracket slice panic, preserved function attrs and copied `cfg` to static, duplicate arg rejection, unit tests; doctests marked ignore for kernel-only crates |
| `kernel/libs/component*/Cargo.toml` | manifests | No dependency/feature issues; no Cargo.lock change |

## Findings

### Fixed

| Sev | Finding | Location | Fix |
|---|---|---|---|
| High | Unicode tab-completion panic: `longest_common_prefix` sliced `&first[..end]` at a differing byte inside a multibyte char (e.g. `é`/`è`); also returned an overlong prefix when one candidate was a prefix of another | `workspace/kernel/src/shell/mod.rs` (old `longest_common_prefix`); now `shell/pure.rs:95` | Character-boundary prefix implementation; host regression tests |
| High | `watch` joined parsed argv into a string and fed `run_line`, losing quotes and allowing embedded `;`/`|`/redirection reinterpretation; rebuilt command registry every run | `workspace/kernel/src/shell/commands/util/watch.rs:31,54` | Dispatch original token vector directly with per-run var expansion, reuse one registry, clear pipe input |
| High | `watch` interval multiply `interval_secs * TIMER_HZ` could panic/wrap; tick delta subtraction could underflow | `workspace/kernel/src/shell/commands/util/watch.rs`, `shell/pure.rs:85` | Saturating `interval_ticks`, saturating tick comparison, sleep wait; host test |
| High | Nested scripting loops had only per-loop 10k cap: 16-deep nested loops gave exponential CPU DoS in kernel | `workspace/kernel/src/shell/mod.rs:70,696` | Shared `MAX_SCRIPT_STEPS = 100_000` budget propagated through all constructs; parse errors set `$?=2` |
| High | `cp` read whole file into RAM (OOM), ignored partial/error writes and returned `Ok`; `mv` cross-mount fallback then unlinked source after failed copy -> data loss | `workspace/kernel/src/shell/commands/vfs/mod.rs:558` (`cmd_cp_impl`), `cmd_write_impl` | Streaming 4 KiB copy with full-write loop and error propagation, same-path guard; `write` uses TRUNCATE and full-write/error |
| High | Redirect and stdin-pipe writes/reads ignored partial writes/errors (`apply_redirect`, `execute_pipeline`) | `workspace/kernel/src/shell/mod.rs:1021` and pipeline `execute_pipeline` | Full write loop, close fd, report errors and set non-zero exit; bounded stdin read |
| Medium | `frame-meta` used argv[1]/len<2 although dispatch passes args without command name -> command always printed usage | `workspace/kernel/src/shell/commands/sys/frame_meta.rs:29` | Use argv[0], reject extra args, strict `parse_hex_u64`; host test |
| Medium | `setenv` accepted empty keys and computed keys (`UPTIME_SECS`, etc.), overriding/violating `env`; `setenv NAME` stored empty instead of POSIX unset | `workspace/kernel/src/shell/commands/util/env.rs:116`, `shell/pure.rs:59` | Pure grammar, rejection messages, unset semantics, map snapshot; host tests |
| Medium | `dmesg`/`audit` silently fell back to defaults on malformed/zero count; klog truncation split UTF-8 and printed whole `???` lines | `workspace/kernel/src/shell/commands/util/mod.rs:160`, `audit.rs`, `shell/pure.rs:77` | Strict positive count parser, UTF-8-safe truncation, avoid per-query Vec of all refs; host tests |
| Medium | NTP server/domain interpolated into `/net/...` paths without validation; NTP validator accepted unsynchronised/version/mode/stratum 16/absurd root dispersion; no Ctrl+C poll in wait loop; partial request writes ignored | `workspace/kernel/src/shell/commands/util/ntpdate.rs:31,60`, `net/nslookup.rs:30`, `shell/pure.rs:147,244` | Hostname validation, RFC checks, interrupt poll, full writes, error/timeout fd closes; host tests |
| Medium | Capture buffer grew unbounded for pipes/redirects; shell reads of grep/stdin were unbounded | `workspace/kernel/src/shell/output.rs:35,71`, `shell/mod.rs:641`, `commands/util/mod.rs:225` | 4 MiB capture cap + truncation warning/exit, 16 MiB bounded reader for grep/stdin; lock-free capture flag |
| Medium | Capture-buffer state and shell-print hot path took a spinlock on every output even when not capturing | `workspace/kernel/src/shell/output.rs` | `AtomicBool CAPTURING` check in macros; capture writes still locked |
| Medium | History push/index used `.expect` panic paths; tab completion could slice at non-char cursor or invalid ranges; relative path completion opened relative path directly (never worked outside `/`) | `workspace/kernel/src/shell/mod.rs` (`shell_main`, `tab_complete`, `complete_replace_word`) | Removed `expect`, bounds/char-boundary guards, resolve completion directory via shell CWD |
| Medium | Output helpers printed/flushed VGA while a userspace display server owned the screen | `workspace/kernel/src/shell/output.rs` (`print_prompt`, `print_text`, `print_char`) | Gate VGA writes on `vasistas_state::kernel_fb_allowed()` |
| Medium | `ls` mtime used incorrect 365-day calendar; `format_mode` used unnecessary `from_utf8_unchecked` | `workspace/kernel/src/shell/commands/vfs/mod.rs:233,301` | Reuse RTC `format_epoch_time`; safe UTF-8 construction |
| Medium | Silo TOML read/write leaked fd on error; silo logs assumed 100 Hz; wasm-run truncated path >63 bytes silently and busy-spun 100 yields as a fake timeout | `workspace/kernel/src/shell/commands/sys/mod.rs:367,813,2294,2321` | Close fd on all error paths, use `format_ticks`, reject long paths, 5 s interruptible sleep wait |
| Medium | `vm` scheme reads corrupted split UTF-8 and were unbounded; writes ignored partial/error results | `workspace/kernel/src/shell/commands/vm.rs:56,82` | Accumulate bytes bounded to 1 MiB then lossy UTF-8; full-write helper |
| Medium | `telnet` trusted scheme read count for slicing, ignored partial writes; sleep helper assumed 10 ms ticks and overflowed on `ms+9` | `workspace/kernel/src/shell/commands/net/telnet.rs`, `net/mod.rs:115` | Clamp read lengths, full-write helper, TIMER_HZ-derived sleeps/timeout |
| Medium | Component linker scan dereferenced raw section with `cur.add(1)` without checking alignment/size/empty bounds; `init_all` ignored initializer failures, silently collapsed duplicate dependency names, treated later-stage deps as prior-stage | `workspace/kernel/libs/component/src/lib.rs:199,217,239,374` | Validated section bounds/count/empty; typed slice; pure `plan_stage`; duplicate/self/later-stage rejection; first failure returned; host tests |
| Medium | Component macro TOML parser could panic on `]` before `[` (`after[bs+1..be]` reversed); `init_component` dropped all function attributes (including `cfg`) and did not guard generated static with `cfg` | `workspace/kernel/libs/component-macro/src/lib.rs`, `build.rs` | Bracket search after `[`, preserve attrs and copy cfg attrs to static, reject duplicate args, unit tests; doctests marked ignore |
| Medium | Hardware component stage re-probed storage/NIC/timer already initialized by `pci_init` -> `hardware::init()` | `workspace/kernel/src/components.rs:200,214,231` | Markers/registry check only; avoids duplicate PCI scans/probes |
| Medium | `BOOT_ARGS` used `static mut Option<&KernelArgs>` unsafely; framebuffer mask shift could panic/overflow for invalid bootloader values | `workspace/kernel/src/lib.rs:121,1052` | `AtomicPtr` Release/Acquire, mask size+shift validation |
| Low | Wheel delta accumulation could overflow `i32` | `workspace/kernel/src/shell/vga_input.rs`, `mouse.rs` | Saturating additions |
| Low | `silo attach` did not check cooperative interrupt flag | `workspace/kernel/src/shell/commands/sys/silo_attach.rs` | Added `is_interrupted()` check |
| Low | Echo issued one console/capture write per argument | `workspace/kernel/src/shell/commands/util/mod.rs` (`cmd_echo_impl`) | Build one line before output |

### Unfixed / residual risk

| Sev | Finding | Location | Status / recommendation |
|---|---|---|---|
| High (design gap) | No privilege/admin authorization for shell commands: new `privilege.rs` sets are not attached to `Task`; shell runs as a kernel Ring-0 task and destructive/admin commands (`reboot`, `shutdown`, `mount`, silo lifecycle, `scheduler`, `trace`, `profile`, `kill`, NTP clock set) execute unconfined. Shell VFS helpers also bypass `enforce_path_for_current_task` (documented as no capability gate for Ring-0 helpers). | `workspace/kernel/src/privilege.rs`, `workspace/kernel/src/shell/commands/**`, `workspace/kernel/src/silo/mod.rs:3698` | Unfixed architecture gap outside shell-only scope (requires Task privilege state + syscall/component wiring). Keep console access strictly trusted/admin or wire privileges before exposing shell to silos/userspace. |
| Medium | `kill`/`top` can kill/suspend arbitrary task IDs including init/current shell; no critical-task guard | `commands/proc/mod.rs:27`, `commands/top/mod.rs:1326` | Unfixed: admin shell historically unrestricted; add critical/current-task guard when privilege model is wired. |
| Medium | Remaining shell uses of unbounded `vfs::read_all`: ELF/test binary loaders (required full image), silo.toml, some `/net`/`/proc` scheme files; large untrusted files could still OOM | `commands/sys/mod.rs` (`read_silo_toml_from_initfs`, test launches), `commands/net/mod.rs:64,252,348`, `commands/top/mod.rs:163`, `commands/sys/heap.rs:822` | Partially bounded (cp/grep/stdin/vm/capture); loading executable images needs full buffers by design. Add size limits if these paths can see untrusted/large files. |
| Low | `parse_silo_toml`/`render_silo_toml` do not escape quotes/newlines; config values could produce malformed TOML | `commands/sys/mod.rs:207,314` | Unfixed; shell input cannot embed newlines in normal line entry, but validate/escape before writing config from untrusted values. |
| Low | Orphaned `util/selftest.rs` (1026 lines) is not declared as a module and references removed helper API; process selftest explicitly skips it | `workspace/kernel/src/shell/commands/util/selftest.rs`, `process/selftest.rs:227` | Not edited; either restore the helper API + register it or delete dead file. |
| Low | Capture/redirect output over 4 MiB is truncated with a warning (intentional OOM bound, behavior change for huge outputs) | `shell/output.rs:35` | Documented trade-off; raise limit or stream to file if huge redirects are required. |
| Low | `shell_main` line editor input buffer fixed at 256 bytes; long input silently truncated; some `silo`/`vm` command output paths still rely on bounded screen/scrollback | `shell/mod.rs` | Existing design; not changed. |

## Checks run (exact commands, exits)

| Command | Exit | Result |
|---|---|---|
| `cargo test --manifest-path workspace/kernel/libs/component-macro/Cargo.toml` | 0 | 3 unit tests passed; 2 doc examples ignored |
| `cargo test --manifest-path workspace/kernel/libs/component/Cargo.toml` | 0 | 4 unit tests passed; 1 doc example ignored |
| `cargo test --manifest-path workspace/kernel-l2-tests/Cargo.toml --test shell_core` | 0 | 12 passed, 0 failed |
| `cargo test --manifest-path workspace/kernel-l2-tests/Cargo.toml --lib` | 0 | 42 passed, 0 failed |
| `cargo test --manifest-path workspace/kernel-l2-tests/Cargo.toml` | 101 | Unrelated baseline compile failures: `tests/kernel_rwlock.rs` imports missing harness symbols (`arch::x86_64::flags_*`, `last_restored_flags`, `reset_flags_tracking`, `FAKE_IF_FLAGS`, `sync::RwLock`); `tests/profiling.rs` via `kernel/src/profiling/mod.rs:353` lacks `arch::xshim::VirtAddr` |
| `cargo test --manifest-path workspace/kernel-lock-tests/Cargo.toml` | 0 | 4 passed, 0 failed |
| `cargo check --manifest-path workspace/kernel/Cargo.toml --target x86_64-unknown-none` | 0 | 0 errors; 21 pre-existing warnings outside shell/component/glue changes |
| `cargo check --manifest-path workspace/kernel/Cargo.toml --target x86_64-unknown-none --features selftest` | 0 | 0 errors; 35 pre-existing warnings (selftest-only dead code/unused imports) |

Not run: QEMU/boot runtime tests and riscv64 target check (target not installed in this environment). `Cargo.lock` was not modified.
