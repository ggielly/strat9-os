# Performance & Security Review — Network Stack, Net Utilities, Web Admin, WebRTC, LLM, WASM

Branch: `review/perf-sec-net`  
Worktree: `/home/etc/src/strat9-os/wt-net`  
Baseline: `0154eea9` (merge of memory review; includes pre-existing net merge artifacts)

## Scope & method

Exhaustive review of every file in the assigned paths:

- `workspace/components/strate-net/**` (library + `strate-net-silo`)
- `workspace/components/netutils/{dhcp-client,ping,telnetd,ice-candidate,udp-tool}/**`
- `workspace/components/strate-web-admin/**`
- `workspace/components/strate-webrtc/**`
- `workspace/components/strate-llm/**`
- `workspace/components/strate-wasm/**`

`Cargo.lock` was not modified. No kernel/driver/ABI source was changed. Shared ABI
kernel check was therefore not required.

Note: the baseline had a **broken partial merge** of `strate-net`: the binary
referenced accept/DNS/counter state and new modules that the checked-in
`state.rs`/`main.rs`/`lib.rs`/`transport.rs`/`vfs.rs` did not provide (24 compile
errors). The merge reconciliation and its hardening are included in the first
commit; protocol behavior documented in `PROTOCOL.md` was preserved and its
conformance tests pass.

## Module checklist

### strate-net (`workspace/components/strate-net`)

| Module | Reviewed | Outcome |
|---|---|---|
| `src/lib.rs` | crate exports, opcodes | Restored module exports and `cfg_attr(not(test), no_std)` for host tests |
| `src/bounded.rs` | bounded FIFO queue | Reviewed; O(n) oldest drop documented as low perf |
| `src/config.rs` | DHCP/DHCPv6 config application, DNS refresh | Reviewed; existing bounds unchanged |
| `src/content.rs` | `/net` info files, stats, ping dequeue | Reviewed; uses restored counters/acceptors |
| `src/datagram.rs` | UDP header encode/decode | Reviewed; fuzz round-trip tests pass |
| `src/device.rs` | shared multi-queue device + legacy path | Added descriptor bounds validation, RX/TX counters/stats; fixed missing `device_stats` |
| `src/dns_cache.rs` | bounded TTL cache | Reviewed; fuzz model/eviction tests pass |
| `src/fuzz.rs` | deterministic test RNG (cfg test) | Reviewed |
| `src/icmp.rs` | echo replies/requests, token matching, bounded queues | Restored hardened token/target/owner matching and bounded ping queues |
| `src/ip.rs` | IP parsing/checksums/CIDR | Reviewed; parsing delegates to ABI literal parsers |
| `src/ipc.rs` | typed IPC payload helpers | Merged public helpers, fid encode/decode, tests; updated stale capacity test for 1 KiB messages |
| `src/limits.rs` (new) | shared RX/bulk bounds helper + tests | Added; unit tested |
| `src/main.rs` | serve loop, clock, event handling, startup | Merged monotonic clock, DNS poll, linger expiry, accept service, multiqueue device, capability gate |
| `src/paths.rs` | path classifier + PROTOCOL conformance | Reviewed; conformance tests pass |
| `src/ports.rs` | ephemeral port allocator | Reviewed; tests pass |
| `src/readdir.rs` | READDIR encoder | Reviewed; fuzz/paging tests pass |
| `src/resolve.rs` | async DNS state machine/cache | Reviewed; bounded pending/cache and cancellation wired into main/close |
| `src/state.rs` | handle/socket/DNS/counter state | Rebuilt coherent union of hardened branch and multi-queue/bulk branch; added limits and non-zero entropy seed |
| `src/syscalls.rs` | syscall wrappers | Reviewed; retains `net_open`/`realtime` capability and clock additions |
| `src/transport.rs` | TCP accept/listen/connect, UDP, EOF/limits | Merged accept pools + listener backlog, socket hygiene, caps, bulk accept framing, UDP datagram semantics |
| `src/vfs.rs` | OPEN/READ/WRITE/CLOSE/STAT/READDIR/BULK | Merged route classifier, ownership checks, acceptor/adopt/orphan close, resolve/DNS cancel, bulk-ring validation |
| `PROTOCOL.md` | wire contract / conformance block | Used as conformance source; doc drift noted low |

### netutils

| Module | Reviewed | Outcome |
|---|---|---|
| `netutils/dhcp-client/main.rs` | /net reads, CIDR mask formatting, boot wait loop | Clamped read lengths; reviewed parsing/loop |
| `netutils/ping/main.rs` | raw argv parsing, resolver, ICMP scheme I/O, stats | Fixed UTF-8 UB/unbounded C strings, UTF-8 truncation boundary, timeout spin fallback, async DNS retry |
| `netutils/telnetd/main.rs` | listener lifecycle, session/idle loop | Clamped reads; reviewed reconnect/idle logic |
| `netutils/telnetd/telnet.rs` | telnet parser, line editor, history, completion | Fixed redraw IAC escaping; reviewed parser bounds (sb/csi/line capped) |
| `netutils/telnetd/out.rs` | buffered terminal/redirect output, input polling | Fixed control-character sanitisation, output abort on failed writes, IAC escaping, read clamp |
| `netutils/telnetd/shell.rs` | VFS shell commands, quoting/redirection | Fixed heap OOM caps, streaming `wc`, allocation-free `tail`, tree/copy/remove depth limits, mv self-copy guard, touch mtime fix |
| `netutils/telnetd/sys.rs` | VFS wrappers, read_file/read_dir, formatting | Clamped read/write lengths; reviewed path normalisation/format helpers |
| `netutils/ice-candidate/main.rs` | STUN config/resolution/UDP exchange | CSPRNG STUN txid with non-zero fallback, bounded reads, async DNS retry |
| `netutils/ice-candidate/lib.rs` (new) + `Cargo.toml` | STUN packet parser | Extracted host-testable parser + malformed/truncation/overflow tests |
| `netutils/udp-tool/main.rs` | UDP bind/echo/heartbeat probe | Clamped scheme reads; reviewed echo/logging behavior |

### web-admin

| Module | Reviewed | Outcome |
|---|---|---|
| `src/main.rs` | listener loop, allocator, router | Reviewed; sequential single-connection model noted residual |
| `src/io.rs` | async socket read/write, cooperative timer | Fixed EAGAIN busy loops, deadline handling/fallback polls, cooperative delay/yield |
| `src/executor.rs` | block_on | Added idle backoff; reviewed pinning/waker |
| `src/net.rs` | file reads, time, IPC path calls | Fixed read clamps, time saturation, bounded IPC call timeout/reply type |
| `src/routes.rs` | auth extractor, rate limiter, handlers, CORS | Returns 401 JSON on auth rejection; constant-time compare; reviewed CSRF/rate limit |
| `src/sysinfo.rs` | /proc /net readers, JSON, kill, WebRTC IPC | Fixed getdents infinite-loop/record layout; capped process list; escaped JSON; reviewed status parsing |
| `src/lib.rs` (new) | host-testable auth/JSON helpers | Added `ct_eq`, `json_escape`, regression tests |
| `assets/dashboard.html` | embedded HTML/JS | Reviewed DOM escaping/fetch/token prompt; no XSS found (fields escaped or numeric) |

### WebRTC

| Module | Reviewed | Outcome |
|---|---|---|
| `src/main.rs` | broker sessions, policy, UDP pinning, IPC opcodes | Fixed alias label injection, monotonic clock fallback, idle CPU spin, zero token, tx fd replacement |
| `src/lib.rs` (new) | parsing/labels/token compare helpers | Added tests for token compare, bounds, endpoints, alias sanitization |

### LLM

| Module | Reviewed | Outcome |
|---|---|---|
| `src/main.rs` | model/tokenizer file load, run loop, allocator | Fixed file read clamps/overflow, BrkGrower checked arithmetic; reviewed prompt/output |
| `src/model.rs` | checkpoint header/tensor offsets, forward, sampling | Strict positive dimension validation, caps, checked offset arithmetic; forward/sample guards |
| `src/kernels.rs` | AVX2/FMA assembly + scalar fallback | Reviewed CPUID/XCR0 gating, tail handling, row clamping, alias safety |
| `src/math.rs` | sqrt/exp/sincos/softmax | Reviewed bounds/NaN behavior; no memory safety issue |
| `src/pool.rs` | thread pool/futex/spin/split | Reviewed memory ordering, generation slots, stack setup, resource bounds |
| `src/tokenizer.rs` | tokenizer.bin parser, encode/decode | Fixed truncated/vocab-size bounds, overflow, out-of-range token guards; tests added |
| `src/lib.rs` (new) | host-testable tokenizer module | Added tests |

### WASM

| Module | Reviewed | Outcome |
|---|---|---|
| `src/main.rs` | wasmi store/limits, WASI shims, IPC loader/runner | Fixed unbounded fd_write iovecs/host allocation, store limits, start fuel, label sanitization, file read/size bounds, BrkGrower overflow |
| `src/lib.rs` (new) | LEU/section/string/label parsing | Extracted + tests for overflow/traversal/truncation |

## Findings

### Fixed

| ID | Severity | Location | Finding | Fix |
|---|---|---|---|---|
| F1 | High | `workspace/components/strate-net/src/state.rs`, `main.rs`, `lib.rs`, `transport.rs`, `vfs.rs` | Partial merge left silo uncompilable and dropped hardened state (ownership, DNS, acceptors, bounds) | Rebuilt coherent merged state/modules; restored hardening; conformance/tests pass |
| F2 | High | `strate-net/src/device.rs:215`, `src/limits.rs:38` | Shared-queue RX descriptor slot/length were trusted; OOB slice over frame pool possible | Validate slot `< NET_POOL_SLOTS` and frame `<= MAX_FRAME_SIZE` before slicing; counters added; unit tests |
| F3 | High | `strate-net/src/vfs.rs:664-676`, `src/limits.rs:48` | `OPCODE_BULK_SETUP` accepted zero/unaligned base and arbitrary length; `bulk_read_tcp`/`bulk_write_tcp` built slices from it | Validate non-zero aligned base, non-zero `<= 1 MiB` length; tests; residual mapping trust noted below |
| F4 | High | `strate-net/src/transport.rs:74-169` | Accept handles are stream-flagged, so kernel bulk reads expected payload in ring while silo returned inline fid (`count=8` framing mismatch) | Deliver accept fid through validated bulk ring when request exceeds inline capacity; added docs/comments |
| F5 | High | `strate-net` `state.rs:58-68`, `vfs.rs:79,102,134,211,240,284`, `transport.rs:131,155` | Unbounded TCP listeners/UDP sockets/open handles could exhaust 16 MiB silo heap | Add caps (listeners 16, UDP sockets 16, open handles 512, existing connection/acceptor caps) returning `ENOBUFS`/`EMFILE` |
| F6 | High | `strate-net/src/vfs.rs:671`, `state.rs:259`, `icmp.rs:80,87,218` | Restored DNS async state, random smoltcp seed/ping tokens/target+owner matching, bounded ping queues, DNS cancellation | Merged hardened implementations; regression tests for limits/cache/paths |
| F7 | High | `strate-web-admin/src/sysinfo.rs:147-173` | `/proc` `getdents` was looped though it returns the whole snapshot each call (infinite duplication/OOM), and entries were parsed with an 11-byte header instead of 12-byte `DirentHeader` | Single call + `DirentIter`, cap 1024 PIDs |
| F8 | High | `strate-web-admin/src/io.rs:32-48,213`, `executor.rs` | Blocking EAGAIN loops and blocking `delay` defeated picoserve timeouts; one idle client froze the single-threaded server (slowloris DoS) | Cooperative `YieldOnce` + poll/timeout loops, deadline/fallback limits, idle backoff |
| F9 | Medium | `strate-web-admin/src/routes.rs:114-144` | Auth extractor rejected with HTTP 200 (`String` content) instead of 401 | Return `(StatusCode::UNAUTHORIZED, JsonContent(...))` |
| F10 | Medium | `strate-web-admin/src/net.rs:125-145,174-212` | Read length overflow/truncation panic, unsaturating clock, unbounded IPC call | Clamp chunks, saturating clock, 2 s IPC call timeout + reply type check |
| F11 | High | `netutils/telnetd/shell.rs:679-840` | `READ_CAP` 2 MiB / `wc` 64 MiB exceeded 512 KiB silo heap; tail allocated Vec of all lines; remote file could OOM daemon | Caps lowered to 64 KiB, streaming `wc`, allocation-free `tail`; tree/copy/remove depth cap 16 and self-move guard |
| F12 | Medium | `netutils/telnetd/out.rs:131-205`, `telnet.rs:221`, `main.rs`, `sys.rs` | Unsanitised output controls allowed terminal escape injection; failed writes kept trying; reads unclamped; IAC byte redraw unescaped | Neutralise C0 controls, stop on failed writes, escape IAC/bytes, clamp reads, fix `write_all` n check |
| F13 | High | `netutils/ping/main.rs:311,366-390,545` | `from_utf8_unchecked` on argv and truncation could create invalid UTF-8 `&str` (UB); unbounded C-string scan; deadline clocks could spin forever on clock failure | Validated UTF-8 with bounded scan/arg count, char-boundary truncation, attempt caps |
| F14 | Medium | `netutils/ice-candidate/main.rs:213`, `ping/main.rs:215`, `ice-candidate/main.rs:92` | STUN txid was predictable time+constant; async `/net/resolve` single EAGAIN read failed cold lookups; unclamped reads | CSPRNG txid (non-zero fallback), DNS retry loop, clamped reads; STUN parser tests |
| F15 | Medium | `netutils/{dhcp-client,ice-candidate,udp-tool}/main.rs` | Scheme read result was used to slice caller buffers without clamp | Clamp returned length at source |
| F16 | Medium | `strate-webrtc/src/main.rs:545`, `src/lib.rs:102-121` | `OP_BOOTSTRAP` alias label allowed `/`/`.`/`..` injected into `/srv/strate-webrtc/<label>` path | Sanitize to alnum/`-_.`, reject `.`/`..` and cap; tests |
| F17 | Medium | `strate-webrtc/src/main.rs:223-243,458-540,587` | Clock failure froze/rolled time (TTL bypass); idle loop busy-spun; token could be zero | Monotonic advance fallback, 1 ms idle sleep on no UDP/IPC, force non-zero token; tx fd replace only on success |
| F18 | High | `strate-wasm/src/main.rs:116-195` | `wasi_fd_write` looped `iovs_len` up to `u32::MAX` and host-allocated `buf_len` from guest (host OOM/DoS) | Cap iovs (64) and total write (256 KiB), stream via 4 KiB stack buffer, checked pointer math |
| F19 | High | `strate-wasm/src/main.rs:266-273` | StoreLimits set memory bytes/instances only; tables/memories unlimited; start function ran with default 0 fuel | Limit memories=1/tables=4/table_elements=4096/instances=2; set 10M fuel before instantiate/start |
| F20 | Medium | `strate-wasm/src/lib.rs:32-121`, `main.rs:313,343,362` | LEB128 accepted overflowing 5th byte; labels allowed path separators; wasm read size checked after extend | Reject invalid LEB/checked add; sanitize labels; enforce size before extend; tests |
| F21 | High | `strate-llm/src/model.rs:121-200` | Malformed checkpoint header could overflow offset multiplications/trigger huge allocations/zero-dim indexing | Strict positive bounds/caps, checked arithmetic, forward/sample guards |
| F22 | High | `strate-llm/src/tokenizer.rs:38-149` | Unbounded `with_capacity(vocab_size)`, unchecked record length, out-of-range byte-fallback/BOS/decode indexing | Validate vocab/truncation/bounds, guard indices; host tests |
| F23 | Medium | `strate-llm/src/main.rs` | Read length not clamped, file/offset overflow, BrkGrower arithmetic overflow | Clamp reads, checked size/growth math |

### Unfixed / residual risk

| ID | Severity | Location | Issue / rationale |
|---|---|---|---|
| R1 | High (design accepted) | `workspace/components/netutils/telnetd/main.rs:63-140`, boot `silo.toml` (out of scope) | telnetd exposes an **unauthenticated** remote VFS shell on TCP/23 and is auto-started in the image. This is documented as a "dev/test console"; adding credentials would change protocol/behavior and boot config is outside assigned scope. Should be removed/disabled for production images. |
| R2 | Medium (documented) | `workspace/components/strate-web-admin/src/main.rs:33-39`, `net.rs` | Admin server is plaintext HTTP with no TLS/security headers; bearer token and telemetry travel in clear text. Must be restricted to trusted management network or TLS proxy. |
| R3 | Medium (documented) | `workspace/components/strate-web-admin/src/routes.rs` (`/api/*` GET routes) | Read-only telemetry (`/api/all`, `/api/processes`, network info) is unauthenticated by explicit design; exposes host/process/network metadata and permits unauthenticated repeated reads. |
| R4 | Medium (performance) | `workspace/components/strate-web-admin/src/main.rs:117-150` | Server handles one connection at a time and closes the listen fid after each response; backlog connections are dropped on close and requests are serialized. Slowloris is now bounded by timeouts but throughput remains limited. |
| R5 | Medium (design) | `workspace/components/strate-webrtc/src/main.rs:119-131,270-305`, `main.rs` `OP_SESSION_OPEN` | Broker has only cookie/token media pinning, no full ICE/DTLS authentication; access is gated by kernel IPC path grants. Documented out of scope in crate header. |
| R6 | Medium (trust boundary) | `workspace/components/strate-net/src/vfs.rs:664-705`, `src/transport.rs:74-169` | Bulk ring address is supplied by kernel VFS via `OPCODE_BULK_SETUP`; silo validates length/alignment but cannot verify mapping ownership itself. Any task allowed direct IPC to `/net` could request a region; kernel path-grant policy is the boundary (kernel owned elsewhere). |
| R7 | Low | all `*-admin`/`*-silo` IPC ports | Control-plane endpoints rely on kernel `silo::grant` path policy; direct IPC clients with path grants can drive brokers/runtimes by design. |
| R8 | Low | `strate-net/PROTOCOL.md` vs code | Doc still says 240-byte payload and some older strings (e.g., listener line format, unknown opcode wording); conformance path table passes. |
| R9 | Low | `strate-wasm/src/main.rs` | `OP_WASM_LOAD_PATH` permits loading any path readable by the silo; wasmi compilation is bounded by 16 MiB input but not by fuel; `RUN_MAIN` resets 10M fuel per call (repeatable CPU by IPC caller). |
| R10 | Low | `strate-llm/src/main.rs` | Whole checkpoint file is loaded into memory; trusted initfs model path. No network/prompt/tool/API-key surface exists (static prompt). |
| R11 | Low | `strate-net/src/bounded.rs:10` | `push_bounded` drops oldest via `Vec::remove(0)` (O(n)); bounded queues small (64/128), acceptable. |

## Checks and exact exits

All commands run in `/home/etc/src/strat9-os/wt-net`.

| Command | Exit | Result |
|---|---|---|
| `cargo test --target x86_64-unknown-linux-gnu --all-features -p strate-net --lib` | 0 | 56 passed, 0 failed |
| `cargo test --target x86_64-unknown-linux-gnu --all-features -p strate-web-admin --lib` | 0 | 2 passed, 0 failed |
| `cargo test --target x86_64-unknown-linux-gnu --all-features -p strate-webrtc --lib` | 0 | 4 passed, 0 failed |
| `cargo test --target x86_64-unknown-linux-gnu --all-features -p strate-llm --lib` | 0 | 2 passed, 0 failed |
| `cargo test --target x86_64-unknown-linux-gnu --all-features -p strate-wasm --lib` | 0 | 4 passed, 0 failed |
| `cargo test --target x86_64-unknown-linux-gnu --all-features -p ice-candidate --lib` | 0 | 3 passed, 0 failed |
| `cargo check --target x86_64-unknown-linux-gnu -p strate-net -p ping -p dhcp-client -p ice-candidate -p udp-tool -p telnetd -p strate-web-admin -p strate-webrtc -p strate-llm -p strate-wasm` | 0 | Host compile check passed; only pre-existing LLM warnings |
| `cargo check --target x86_64-unknown-none -Z build-std=core,alloc -Z build-std-features=compiler-builtins-mem -p strate-net -p ping -p dhcp-client -p ice-candidate -p udp-tool -p telnetd -p strate-web-admin -p strate-webrtc -p strate-llm -p strate-wasm` | 0 | `no_std` compile check passed |
| `cargo test --target x86_64-unknown-linux-gnu -p ping --bins --no-run` (earlier probe) | 101 | Expected: `#![no_main]`/`#[panic_handler]`/`#[alloc_error_handler]` binaries are not host test harnesses; pure helpers were extracted only where testable (`ice-candidate` lib + other new libs) |

`Cargo.lock` unchanged (`git diff --stat main..HEAD -- Cargo.lock` is empty).

## Commits

- `41f49e7b` `fix(strate-net): repair post-merge silo state and harden bounds`
- `999db7fc` `fix(netutils): harden telnetd IO bounds, STUN txid and CLI parsing`
- `ba6921f1` `fix(web-admin): fix process listing, slowloris timeouts and auth status`
- `9ed10b9b` `fix(webrtc): bound label aliases, keep clocks monotonic and idle-sleep`
- `1b842bfc` `fix(llm): validate checkpoint/tokenizer bounds and allocation math`
- `48e9036d` `fix(wasm): bound WASI iovecs, store limits, labels and start fuel`
- `3bb5fd87` `test(components): add host-testable helper libraries and regression tests`
- `15e77b88` `fix(netutils): retry asynchronous /net/resolve reads until DNS completes`
- docs commit: `docs(review): record perf-sec-net network/stack audit`
