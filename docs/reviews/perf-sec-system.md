# Performance & Security Review — Init, Config, Console/Admin, API, Rendezlarjan, Test Silos

Branch: `review/perf-sec-system` (worktree `/home/etc/src/strat9-os/wt-system`)
Scope reviewed (`workspace/components/**`):
`strate-init`, `init-config`, `strate-console`, `strate-console-admin`, `api`,
`rendezlarjan`, `strate-silo-test`, `strate-mem-test`.
No files outside scope were modified. `Cargo.lock` untouched.

## Module checklist
| Module / file | Reviewed | Notes / changes |
|---|---|---|
| `strate-init/src/main.rs` | yes | file read bounds/try_reserve, init.target spec cap, valid cmdline target precedence, reload live-SID plan, host tests for config mapping/grants |
| `strate-init/src/supervisor.rs` | yes | stale pid clear, restart/stopped health states, bounded control drain, restart failure state |
| `strate-init/src/control.rs` | yes | sender/health authorization, UTF-8 safe reply truncation, reload live SID names |
| `strate-init/src/launcher.rs` | yes | wasm/path framing and sha256 flow reviewed; no high/medium defect found |
| `strate-init/src/fmt.rs` | yes | allocation-free formatters reviewed; no defect found |
| `init-config/src/lib.rs`, `model.rs` | yes | 9-bit mode boundary, ServicePath traversal/control rejection |
| `init-config/src/parse.rs` | yes | size/table/diagnostic caps, oversized input fail-closed |
| `init-config/src/validate.rs` | yes | strate grants validated with silo grants, duplicate detection across both, high mode bits rejected |
| `init-config/src/plan.rs` | yes | duplicate silo-name drop, fixed SID reload ownership, live reservation API |
| `init-config/src/policy.rs`, `sha256.rs` | yes | pure policy/backoff and hashing reviewed; no defect found |
| `init-config/src/tests.rs`, `tests/exhaustive.rs` | yes | existing 55 + 151 host tests incl. new regressions |
| `strate-console/src/main.rs` | yes | saturating clock/blink arithmetic, host-gated test handlers |
| `strate-console/src/input.rs` | yes | bounded poll-batch drain and pending buffer constant |
| `strate-console/src/renderer.rs` | yes | zero-copy row offset fix, surface geometry validation, display info length/NUL and `×` parsing, stack damage packet, removed unsafe Send impl, host tests |
| `strate-console-admin/src/main.rs` | yes | overlong-line reject, persistent pending input, UTF-8 backspace pop, path/128KB read bounds, moved `_start` out of panic handler, host tests |
| `api/src/lib.rs` | yes | traits/FFI-free structures reviewed; no defect found (0 host tests) |
| `rendezlarjan/src/lib.rs`, `thread.rs` | yes | thread listing caps/parser, EINTR join retry, exit yield, host tests |
| `rendezlarjan/src/sync/{mod,mutex,condvar,rwlock,semaphore,once,barrier}.rs` | yes | Once futex wait, Barrier total clamp; mutex/rwlock/condvar/semaphore protocol reviewed; host tests |
| `strate-silo-test/src/{main,syscalls,exec,exec_helper}.rs` | yes | stats read bound, credential syscall guard, raw syscall/thread/fork tests reviewed |
| `strate-mem-test/src/{main,stressed,mem_region,mem_region_proc}.rs` | yes | checked page math, mapping base/size validation, buffer read/write count guards |
| `strate-mem-test/src/{gui_common,gui_authority,gui_display,gui_mem}.rs` | yes | pipe count guards, mmap base checks, read clamping, fd cleanup |

## Findings (severity — location — status)
### High
1. **Strate-level grants bypassed all grant policy validation.** `validate_silo_with_allowlist` only inspected `def.grants`, while the planner aggregates `def.strates[*].grants` into the kernel grant set. A WASM/USR silo could request `irq`/`pci`/`dma` or read-write path grants on a strate and bypass the family ceiling; duplicate checks were also bypassed. **Fixed** `init-config/src/validate.rs:127` (validates both tables, cross-table duplicate detection) + regression `strate_grants_are_validated_with_silo_grants`.
2. **Modes above 9 bits passed the family ceiling check.** `Mode::is_subset_of` masks to three 3-bit groups, so e.g. `0o1000` satisfied every ceiling and reached `SiloConfig::mode`. **Fixed** `init-config/src/validate.rs:110` rejects `mode & !0o777` + regression `mode_above_nine_bits_is_rejected`.
3. **Zero-copy renderer wrote every glyph scanline to the same pixel row.** `render_row` computed `row * stride` instead of `(row * GLYPH_H + gy) * stride`, corrupting the framebuffer. `map_surface` also trusted untrusted/malformed info fields (`bpp` cast to `u8`, unchecked stride/shifts, zero rows mapped via `rows.max(1)`), enabling out-of-bounds writes for malformed geometry. **Fixed** `strate-console/src/renderer.rs:301`, `739` (bounds in `parse_surface_format`, geometry-known gate, contiguous row offsets) + host tests `surface_format_rejects_unsafe_geometry`, `display_size_parses_ascii_and_multibyte_separator`.
4. **Display size parsing panicked on the `×` separator.** `val[x_pos + 1..]` sliced into the middle of the 2-byte UTF-8 character. **Fixed** `renderer.rs:802` (separator byte length) + host test.
5. **`/srv/init` authorization accepted sender 0 for a stopped admin child (pid 0),** and stale PIDs remained after a child exited, risking PID-reuse authorization and blocking `start`. **Fixed** `strate-init/src/control.rs:125` (sender nonzero, live Ready match) and `supervisor.rs:236` (clear pid on reap, `Stopped`/`Failed` health).
6. **Reload ignored the boot selection overrides** (`/initfs/init.target`, `init.target=`/`init.disable=` cmdline), silently re-enabling disabled silos after reload; invalid cmdline target also overrode the file policy. **Fixed** `strate-init/src/main.rs:253,316` + host test `cmdline_target_requires_a_known_profile`.
7. **Reload destroyed silos with explicit fixed SIDs.** Every live runtime SID was passed as reserved, so the planner rejected the same silo's fixed SID as "already used" and the reload removed it. **Fixed** `init-config/src/plan.rs:134` (`build_plan_with_reserved_live`) and `strate-init/src/control.rs:226` + regression `reload_live_reservation_allows_fixed_sid_for_owning_silo`.
8. **Unbounded config parser** allowed crafted `/initfs/silo.toml`/wasm overlay up to 64 MiB to allocate unbounded silo/strate/diagnostic tables and drive recursive Tarjan/quadratic planner work. **Fixed** `init-config/src/parse.rs:38-56` (256 KiB input, 256 silos, 64 strates/silo, 256 diagnostics; fail-closed) + `parser_enforces_size_and_table_bounds`.
### Medium
9. **`read_file` could abort PID 1 on allocation failure** (`try_reserve` absent), and trusted an oversized read count before slicing. **Fixed** `strate-init/src/main.rs:120`.
10. **Service paths accepted traversal/control characters** (`..` segments, NUL/control chars). **Fixed** `init-config/src/model.rs:96` + test.
11. **Duplicate silo names survived planning** and made `/srv/init` command/reload lookup ambiguous. **Fixed** `init-config/src/plan.rs:363` + test.
12. **Console display info read length was ignored** (parsed all 256 bytes including NUL padding), shifting defaults/size parsing. **Fixed** `renderer.rs:143-151`.
13. **Console input drain was unbounded** while input floods could starve render/blink; cursor blink catch-up loop was O(now/500) and `now_ms` used unchecked arithmetic. **Fixed** `strate-console/src/input.rs:36-83`, `main.rs:128-145,183`.
14. **`console-admin` silently truncated modules at 128 KiB**, did not check read counts, accepted relative module paths, silently truncated overlong lines, lost bytes after newline in one batch, and popped multi-byte UTF-8 by byte. **Fixed** `strate-console-admin/src/main.rs:119,147,202,522,576` + host tests; `_start` moved out of `panic_handler` (`:714`).
15. **Supervisor control drain was unbounded**, so a `/srv/init` sender could starve `waitpid`/reaping; reply truncation could cut UTF-8. **Fixed** `supervisor.rs:388`, `control.rs:97`.
16. **`rendezlarjan::Once` busy-spun while initializing**, `Barrier::new` allowed out-of-range total (counter overflow into phase in release), `thread_list` had unbounded read/allocation/entry count, `thread_exit` spun on failure and `thread_join` didn't retry `EINTR`. **Fixed** `sync/once.rs:56-62`, `sync/barrier.rs:43`, `thread.rs:69-95,133,190` + host tests.
17. **Test silos trusted kernel-reported sizes/addresses/counts:** invalid zero `mmap`/`mem_region_map` addresses or size mismatches were dereferenced, read/write counts > slice panicked, `pages * PAGE_SIZE` could overflow, thread stats read was unbounded, and `setuid/setgid` ran even when `getuid/getgid` failed. **Fixed** `strate-mem-test/src/{main,stressed,mem_region,mem_region_proc,gui_common,gui_authority,gui_display,gui_mem}.rs`, `strate-silo-test/src/{main,syscalls}.rs`.

## Unfixed / residual risk
- `/srv/init` authorization is still the documented pid-based approximation (`control.rs` module header): the kernel exposes no pid→silo/capability query, so a process reusing an authorized admin child PID between death and reap could pass. Stale pids are now cleared promptly, but a real capability check needs a kernel API.
- `supervisor::stop_child` / `stop_silo_child` use silo-scoped `silo_stop`/`silo_kill`; in a multi-strate silo stopping one strate stops the whole silo and leaves sibling state stale. Requires a kernel per-strate stop API.
- Supervisor restart backoff sleeps inline in the single reap loop (up to 30 s with high `max_restarts`), delaying other reaps and control commands. Bounded by `max_restarts` and config trust.
- Boot/reload `wait_for_service` polls sequentially up to ~10 s per missing provider; many broken dependencies lengthen boot/reload.
- `supervisor::CAPACITY` is 64; a configuration with more than 64 strates logs a warning and leaves excess strates unsupervised. Config caps still allow >64 total strates.
- Console zero-copy rendering validates geometry userspace-side but still relies on `SYS_MMAP`/display backend enforcing the requested `stride * height` length; not runtime-QEMU-tested here.
- Parser limits (256 KiB / 256 silos / 64 strates per silo) reject configs above those deliberate bounds.
- `api` crate has no runtime tests (traits only). Test binaries (`silo-test`, `mem-test`, `strate-init`, console/admin) were compile-checked for `x86_64-unknown-none`; their runtime behavior was not executed in QEMU/kernel here.

## Checks run (exact commands, exits)
- `cargo test --target x86_64-unknown-linux-gnu --all-targets --all-features -p init-config -p rendezlarjan -p strat9-components-api -p strate-init -p strate-console -p strate-console-admin`
  - exit `0`: init-config unit 55 passed + exhaustive 151 passed; rendezlarjan 7; strat9-components-api 0; strate-init 3; strate-console 3; strate-console-admin 3; 0 failed.
- `cargo check --target x86_64-unknown-none -p strate-init -p init-config -p strate-console -p strate-console-admin -p strat9-components-api -p rendezlarjan -p silo-test -p mem-test`
  - exit `0`.
- `cargo fmt --check -p init-config -p rendezlarjan -p strate-init -p strate-console -p strate-console-admin -p silo-test -p mem-test`
  - exit `0`.
- Kernel-l2 / kernel-lock suites: not run — no shared kernel code was modified by this review.
