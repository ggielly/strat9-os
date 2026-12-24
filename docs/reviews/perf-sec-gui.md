# Performance & Security Review — GUI / Framebuffer / Display / Input Stack
Branch: `review/perf-sec-gui`
Worktree: `src/strat9-os/wt-gui`
Date: 2026-12-24 (baseline `cd1f63c9`)

## Scope & method
Reviewed the real implementation under:
- `workspace/kernel/src/framebuffer/**`, `workspace/kernel/src/vasistas_state.rs`
- `workspace/libs/fbsurface/**`, `workspace/libs/ansi-sgr/**`
- `workspace/components/vasistas-protocol/**`, `vasistas-core/**`, `vasistas-backend/**`,
  `vasistas-client/**`, `vasistas/**`
- `workspace/components/lucarne/**`, `lucarne-theme/**`, `terminal-core/**`
- `workspace/components/input-protocol/**`, `input-client/**`, `strate-input/**`, `keymap/**`

`docs/GUI_AUDIT_2026-11.md` was used as design context and cross-checked against code.
`docs/CONSOLE_MODES.md` does not exist in this worktree (only `docs/GUI_AUDIT_2026-11.md`,
`docs/architecture-ipc-access-levels.md` and `docs/reviews/`), so its claims could not be
checked. No `Cargo.lock` changes were made.

## Module checklist
| Module | Reviewed | Outcome |
|---|---|---|
| `kernel/src/framebuffer/mod.rs` | `CanvasBuffer`, dirty rects, blit/present, 24/32 bpp, present throttle | Checked bounds, stride/pitch, dirty clipping via callers; no new defect |
| `kernel/src/framebuffer/surface.rs` | `Surface`, `Presenter`, rate limit, format check, damage transfer | Verified clipped blits and damage preservation; no new defect |
| `kernel/src/framebuffer/generic.rs` | scalar fill/blit/blend/convert | No issue |
| `kernel/src/framebuffer/x86/**` | SSE2/SSSE3 ops, disassembly notes, `rep movsq` | Checked alignment/count; toolchain workarounds retained; no issue |
| `kernel/src/framebuffer/aarch64/**` | NEON fallbacks | Scalar forwarding; no issue |
| `kernel/src/framebuffer/fpu.rs` | FXSAVE/FXRSTOR guard | Checked alignment/options; AVX explicitly out of contract |
| `kernel/src/framebuffer/gpu/**` | `CpuFramebuffer` fill/blit, DRM stub | Fixed out-of-range pointer add and unchecked offsets in `fill_rect`/`blit` |
| `kernel/src/framebuffer/tests.rs` | existing host/inline tests | Reviewed; no change required |
| `kernel/src/vasistas_state.rs` | exclusive display ownership state | Fixed acquire/release PID race with a single packed atomic; test added |
| `libs/fbsurface/src/geom.rs` | `Dims`, `Rect`, `RectSet` | Reviewed saturation/clipping; fixed `total_area` overflow; test added |
| `libs/fbsurface/src/format.rs` | masks/shifts/validity/pack/unpack | Checked constructors validate layouts (`is_valid`); direct invalid `from_masks` shifts remain caller misuse (low) |
| `libs/fbsurface/src/ops.rs` | scalar ops/blend | Checked exact blend math; no issue |
| `libs/fbsurface/src/canvas.rs` | validation, clipping, blit/blend/convert, damage | Checked geometry/pitch/alignment/overflow; no new defect |
| `libs/fbsurface/src/view.rs` | borrowed/raw views, `Source` | Checked length/alignment validation; no new defect |
| `libs/fbsurface/src/owned.rs` | heap surface, damage merge | Checked allocation overflow and view lifetime; no issue |
| `libs/fbsurface/tests/exhaustive.rs` | geometry/format/clip edge cases | Run in suite |
| `libs/ansi-sgr/src/lib.rs` | SGR parsing, xterm palette | Checked allocation-free parsing and all-or-nothing state; no issue |
| `components/vasistas-protocol/src/header.rs` | header decode/encode | Fixed acceptance of frames above `MAX_MESSAGE_BYTES`; test added |
| `components/vasistas-protocol/src/commit.rs` | commit rect count/extents | Checked overflow in i64 and exact length; no issue |
| `components/vasistas-protocol/src/message.rs` | all 30 bodies, `InputRecord`/`InputBatch` | Fixed missing documented input field bounds (KEY/BUTTON/AXIS/TEXT/FOCUS); tests added |
| `components/vasistas-protocol/src/constants.rs` | limits + event path helper | Added bounded client event-path validator (`/srv/vasistas/c/<digits>`); tests added |
| `components/vasistas-protocol/src/opcode.rs`, `error.rs`, `lib.rs` | opcodes/features/errors/re-exports | No issue beyond header/input fixes |
| `components/vasistas-core/src/core.rs` | sessions/surfaces/buffers/commit/damage/quota/z-order/retire | Fixed MAXIMIZE clamp for outputs >4096 and `set_geometry` format update; tests added |
| `components/vasistas-core/src/server.rs` | framing, HELLO/WELCOME, dispatch, errors | Added `MAX_MESSAGE_BYTES` enforcement before decode; test added |
| `components/vasistas-core/src/types.rs`, `backend.rs`, `lib.rs` | handles generations, sessions, limits | Checked generation/size parsing and release rings; no new defect |
| `components/vasistas-backend/src/pixels.rs` | `SharedPixels` bounds/copies | Fixed `copy_rect_to` u32 row sum overflow; checked geometry validation |
| `components/vasistas-backend/src/damage.rs`, `region.rs`, `disjoint.rs`, `layout.rs` | damage/occlusion/shatter/clip | Fixed area sum saturation and test; extreme-coordinate union/subtract limitation noted below |
| `components/vasistas-backend/src/dmg2.rs` | DMG2/DMG3 encoding | Checked pre-validation, u16 bounds and short buffers; no issue |
| `components/vasistas-client/src/lib.rs` | HELLO/event loop, `Buffer` mappings, replies | Fixed safe-API soundness (`pixels*` now `unsafe` + private `addr`/validated `pixel_len`), validated `BUFFER_CREATED` against request and kernel-returned mapping size; tests added |
| `components/vasistas-client/src/bin/**` | demo/stress clients | Updated unsafe pixel call sites; gated freestanding attrs/handlers for `--all-targets` |
| `components/vasistas/src/main.rs` | compositor backend, cursor, input routing, main loop | Fixed screen geometry validation, cursor copy checks, copy bounds, HELLO path namespace check, frame length cap; test-build gating |
| `components/lucarne/src/main.rs` | desktop event loop, ping-pong commit, input | Updated unsafe pixel accessors; gated freestanding attrs/handlers |
| `components/lucarne/src/desktop.rs`, `geom.rs` | window manager, damage, painting | Checked indices/clamps/clipping; no new defect |
| `components/lucarne/src/renderer.rs` | glyph grid rendering | Added row/col bounds guard in public `render_cell` |
| `components/lucarne-theme/src/*` | Serenity/CDE/Win95 drawing, assets, fonts | Checked clipping/indexing; fixed Win95 scrollbar clamp panic; test added |
| `components/terminal-core/src/terminal.rs` | terminal state, scrolling, SGR dispatch | Fixed grid dimension clamp (`MAX_COLS`/`MAX_ROWS`); test added |
| `components/terminal-core/src/ansi.rs` | VTE action mapping, SGR parser | Fixed truecolor `38;2;r;g;b` parameter indices and clamping; test added |
| `components/terminal-core/src/scrollback.rs` | ring buffer lines | Bound `push_line` to `cells.len()` as well as `MAX_COLS` |
| `components/terminal-core/src/font_data.rs`, `lib.rs` | font table, tests | No issue |
| `components/input-protocol/src/**` | normalized events/records/batches/subscriptions | Checked strict lengths, UTF-8/text padding, field ranges; no issue |
| `components/input-client/src/**` | subscribe/poll/focus/reset decoding | Checked no-alloc path and malformed handling; no issue |
| `components/keymap/src/**` | scancode/modifier/dead-key/HID mapping | Checked table bounds and UTF-8 output; no issue |
| `components/strate-input/src/**` | inputd event buffering/subscribers/focus | Checked record validation; focus/subscriber path spoofing limitation noted below; test-build gating |

## Findings
### Fixed
| # | Sev | Location | Finding | Status |
|---|---|---|---|---|
| F1 | High | `workspace/components/vasistas-client/src/lib.rs:297-342` | `Buffer::pixels`/`pixels_mut` were safe methods over a `pub addr` field; safe callers could forge a `Buffer` or reuse it after `destroy_buffer`/`close` and create a dangling slice (UB). | **Fixed**: `addr`/`pixel_len` private, pixel length stored from validated mapping, accessors are `unsafe fn` with `# Safety`; lucarne/demo/stress call sites carry SAFETY comments. |
| F2 | Medium | `workspace/components/vasistas-client/src/lib.rs:602,1221,1255` | `alloc_buffer` trusted the server-supplied `region_len` and geometry, ignoring `SYS_MEM_REGION_MAP`'s returned actual mapping size; a malformed server could make the client slice past its mapping. | **Fixed**: validate `BUFFER_CREATED` dims/stride against the request, require `region_len` and kernel `mapped_len` to cover the pixels and `region_len <= mapped_len`, use `mapped_len` for `funmap`; pure validator test added. |
| F3 | Medium | `workspace/components/vasistas-protocol/src/header.rs:93,128`; `vasistas-core/src/server.rs:306` | Header codec accepted `message_bytes` above `MAX_MESSAGE_BYTES`; `Server::handle` also decoded arbitrarily large datagrams. | **Fixed**: reject > 1008 on header encode/decode and before server decode (`ERROR_BAD_LENGTH`); tests added. |
| F4 | Medium | `workspace/components/vasistas-protocol/src/message.rs:91` | `InputRecord::check` omitted documented A.5/A.3.1 field constraints: BUTTON/KEY value outside 0/1, AXIS code outside 0/1, TEXT nonzero code, FOCUS nonzero code/value were accepted. | **Fixed**: enforce documented ranges and add regression cases. |
| F5 | Medium | `workspace/components/vasistas/src/main.rs:1976`; `vasistas-protocol/src/constants.rs:114` | Unauthenticated HELLO drove `ipc_connect(HELLO.path)` to any IPC namespace path, allowing replies/messages to be injected into arbitrary services. | **Fixed**: only well-formed `/srv/vasistas/c/<decimal pid>` paths are connected; unit tests cover accepted/rejected forms. Ownership tie to sender PID remains a documented cooperative limitation (see unfixed). |
| F6 | Medium | `workspace/components/vasistas/src/main.rs:2108,349,374,656,1606` | Screen geometry from `/dev/vasistas/info` was not validated (zero/oversized/U16-overflowing dimensions, stride < width*4); cursor save/restore and layered copies computed raw offsets without bounds checks. | **Fixed**: reject invalid geometry at startup; checked row/offset/buffer bounds in cursor save/restore and layer copy; cap frame length at `MAX_MESSAGE`. |
| F7 | Medium | `workspace/components/terminal-core/src/terminal.rs:79` | `TerminalCore::new/init_in_place` stored arbitrary `cols`/`rows`, but the fixed `[[Cell; 256]; 64]` grid and cursor/erase/scroll loops indexed by them: out-of-bounds panic/DoS on dimensions >256/64. | **Fixed**: clamp to `MAX_COLS`/`MAX_ROWS`; test constructs 1000×1000 terminal and erases. |
| F8 | Medium | `workspace/components/terminal-core/src/ansi.rs:173` | Truecolor `38;2;r;g;b` required a nonexistent 6th parameter and read indices 3/4/5, so standard truecolor fell back to palette 7; channels/256-color index truncated u16→u8. | **Fixed**: read indices 2/3/4 and clamp to 255; test added. |
| F9 | Medium | `workspace/components/lucarne-theme/src/win95.rs:1348` | `scrollbar_thumb_rect` called `.clamp(8, inner_h)`; for track height < 32 (`inner_h < 8`) `Ord::clamp` panics, reachable via `paint_scrollbar` on short rects. | **Fixed**: clamp to `min(8, inner_h)`, i64 range math, clamped origin; small-track regression test added. |
| F10 | Low | `workspace/kernel/src/vasistas_state.rs:68` | Two separate atomics (owner count + PID) let a last-release clear a new owner's PID after a concurrent re-acquire. | **Fixed**: single packed `AtomicU64` state; standalone regression test passes. |
| F11 | Low | `workspace/kernel/src/framebuffer/gpu/mod.rs:38` | `CpuFramebuffer::fill_rect` called `buffer.add(offset)` even when clipping left zero width and used unchecked row offsets; `blit` used unchecked destination offsets. | **Fixed**: early return on zero clipped width, checked row/offset arithmetic. Existing L2 GPU suite passes. |
| F12 | Low | `workspace/components/vasistas-core/src/core.rs:628,765` | `set_geometry` validated format but never stored it; `WINDOW_ACTION_MAXIMIZE` passed raw output dims to `set_geometry`, failing when output >4096. | **Fixed**: store format, clamp maximize to `MAX_SURFACE_DIM`; test added. |
| F13 | Low | `workspace/libs/fbsurface/src/geom.rs:327`; `vasistas-backend/src/damage.rs:132`, `region.rs:203` | `total_area`/`area` summed areas without saturating; extreme caller rects could overflow u64 debug panic. | **Fixed**: saturating sums; tests added. |
| F14 | Low | `workspace/components/vasistas-backend/src/pixels.rs:159` | `copy_rect_to` added `u32` rows before casting (`dst_y + row`), overflowing at u32 boundary. | **Fixed**: widen each term to `usize` before adding. |
| F15 | Low | `workspace/components/lucarne/src/renderer.rs:59` | Public `render_cell` indexed `term.screen[row][col]` unchecked. | **Fixed**: bounds check against `term.rows`/`cols`. |
| F16 | Low | `workspace/components/terminal-core/src/scrollback.rs:116` | `push_line` used `cells[..len]` without checking slice length. | **Fixed**: clamp copy length to `cells.len()`. |
| F17 | Low | GUI no_std binaries (`vasistas-client/src/bin/*`, `lucarne/src/main.rs`, `vasistas/src/main.rs`, `strate-input/src/main.rs`) | `cargo test --all-targets` compiled freestanding bins with test harness and failed on duplicate `panic_impl` (and `_start`/allocator handlers). | **Fixed**: `cfg_attr(not(test), no_std/no_main)` and test-gated handlers/entry points; all requested/all-targets suite now builds. |

### Unfixed / residual risk
| # | Sev | Location | Finding | Disposition |
|---|---|---|---|---|
| U1 | High (known cooperative gap) | `vasistas/src/main.rs:1491`, `vasistas-backend/src/lib.rs` contract | Server calls `free_retired` and frees its mapping immediately after retire, but never revokes/unmaps the client's granted mapping/handle. Kernel reference counting prevents a server-side UAF, and the client `Buffer` risk was fixed in F1; a hostile client can still keep old mappings after `DESTROY_BUFFER`/surface destroy and bypass the pixel quota (memory pinning). `handle_revoke` only removes the caller's own capability and grants do not track/revoke children. | Requires kernel endpoint capability revocation/unmap API (K3/K4); document as accepted cooperative limitation. |
| U2 | Medium (known cooperative gap) | `vasistas/src/main.rs:1976`, `strate-input/src/main.rs:307` | Event paths are namespace-validated but not bound to the sending process identity: a local client can still name another display client's `/srv/vasistas/c/<pid>` port (inject replies/grants) or guess another subscriber path for `INPUTD_MSG_FOCUS` and steal focus. `HELLO.pid` is explicitly non-identity; `IpcMessage.sender` is a port badge, not a PID. | Needs kernel pid/endpoint capability binding; documented cooperative K3/K4 gap. |
| U3 | Medium | `vasistas/src/main.rs:675` | `copy_visible` wraps client-writable shared memory in `slice::from_raw_parts` for the layer copy; bounds are validated, but a concurrent client write is a formal data race/torn-pixel source rather than use of volatile reads. | Consider volatile/bounded copy or mapping revocation in a future hardening pass. |
| U4 | Low | `vasistas-core/src/server.rs:281` | `Server::disconnect` clears the peer slot even when `close_session` fails with `Limit` (full retired queue), orphaning the core session until drop. Adapter drains retired each loop so rare, but core has no retry path. | Keep documented behavior; verify adapter drain invariant before non-cooperative clients. |
| U5 | Low | `terminal-core/src/ansi.rs:150` | SGR parser handles only the first numeric parameter (e.g. `1;31` applies bold only; 90..97 falls to reset) and only 8-color palette values for 256-color indices. | Accessibility/visual fidelity issue; not memory/security. Left as existing behavior to avoid protocol/UI semantics changes. |
| U6 | Low | `fbsurface/src/format.rs`, `vasistas-backend/src/region.rs:392` | Direct `Format::from_masks` with invalid shift can panic in `pack`/`unpack`; region union/subtract of unrealizable extreme coordinates (>u32 width) can truncate width. All crate entry points validate layouts / server feeds clipped screen rects. | Documented limitation; low priority public-API hardening. |
| U7 | Low | `lucarne-theme/src/serenity.rs:513` | `paint_fill` multiplies image dimensions by a scale derived from rect dimensions in u32; extreme rects can overflow. Desktop surfaces are clamped to protocol `MAX_SURFACE_DIM` (4096). | Accepted theme API limitation. |
| U8 | Low | `strate-input/src/main.rs:110` | `EventBuffer` holds 16 records, while one read may contain up to 64 scancodes or 8 mouse packets; excess events are dropped (`push` returns false, `push_text` false) without applying backpressure/reset. | Input-loss under burst, not memory safety; noted for follow-up. |

## Documentation / claims checked
- `docs/GUI_AUDIT_2026-11.md` claims the server frees retired regions only after the client mapping is gone; the code's `take_retired`/`free_retired` loop does not revoke the client mapping (U1). The doc itself lists K3/K4 as conditional gaps.
- The audit's A.6 section says the global budget is not computed, while `vasistas/src/main.rs` now calls `install_global_budget` from `/proc/meminfo`; the doc is stale on this point.
- `docs/CONSOLE_MODES.md` is absent from this worktree; no claims from it were verified.
- `vasistas-protocol` Header/body limits and `InputRecord` rules were checked against A.1/A.3.1/A.5 tables; gaps fixed in F3/F4.

## Verification (actual commands / exits)
All commands run from `/home/etc/src/strat9-os/wt-gui`.

1. Required GUI package test command (includes lucarne/vasistas/strate-input: the only other GUI packages in scope manifests):
```
cargo test --target x86_64-unknown-linux-gnu --all-targets --all-features \
  -p fbsurface -p ansi-sgr -p vasistas-protocol -p vasistas-core -p vasistas-backend \
  -p vasistas-client -p input-protocol -p input-client -p lucarne-theme \
  -p strat9-keymap -p terminal-core -p lucarne -p vasistas -p strate-input
```
Exit: `0` (all test binaries passed; e.g. fbsurface 51 + exhaustive 164, vasistas-protocol 28, vasistas-core 65, vasistas-backend 60, vasistas-client 24, input-protocol/client etc, lucarne 6, lucarne-theme 49, terminal-core 9, strate-input 10).

2. Focused kernel framebuffer L2 suites:
```
cargo test --manifest-path workspace/kernel-l2-tests/Cargo.toml \
  --test framebuffer_gpu --test framebuffer_generic --test boot_graphics
```
Exit: `0` — framebuffer_gpu 70 passed, framebuffer_generic 72 passed, boot_graphics 10 passed.

3. Full kernel L2 suite attempt:
```
cargo test --manifest-path workspace/kernel-l2-tests/Cargo.toml
```
Exit: `101` — unrelated pre-existing compile failures in `kernel_rwlock` / `profiling` (unresolved imports `flags_restore_count`, `flags_save_count`, `last_restored_flags`, `reset_flags_tracking`, `FAKE_IF_FLAGS`, `sync::RwLock`, `arch::xshim`); not caused by GUI changes.

4. Kernel compile check after kernel edits:
```
cargo check --manifest-path workspace/kernel/Cargo.toml --target x86_64-unknown-none
```
Exit: `0` (20 pre-existing warnings).

5. Kernel ownership regression (standalone, no kernel link required):
```
rustc --edition 2021 --test workspace/kernel/src/vasistas_state.rs \
  -o /tmp/opencode/vasistas_state_test && /tmp/opencode/vasistas_state_test
```
Exit: `0` — 1 passed.

6. Display server no_std target check:
```
cargo check -p vasistas --target x86_64-unknown-none
```
Exit: `0`.

7. Formatting:
```
rustfmt --edition 2021 --config-path rustfmt.toml --check <all 24 changed .rs files>
```
Exit: `0`. `cargo fmt --all -- --check` exits `1` on pre-existing unrelated diffs outside scope (bootloader, riscv64, kernel IPC/network files, etc.).

## Commit log (branch `review/perf-sec-gui`)
```
1147b25b fix(framebuffer): atomically track display ownership and bound CPU fills
a037e831 fix(vasistas): enforce protocol size, input record and event path limits
b48ec4dc test(gui): make freestanding server binaries test-buildable
7d1d56a1 fix(vasistas-client): validate buffer mappings and make pixel accessors unsafe
76098217 fix(vasistas): validate screen geometry and client event port paths
ecd401ee fix(terminal): clamp grid size and decode truecolor SGR correctly
78d958fa fix(gui-libs): saturate damage areas and bound scrollbar/dest arithmetic
83b7be39 style(gui): format changed Rust sources
```
