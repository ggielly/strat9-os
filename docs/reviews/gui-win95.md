# Review — Win95 desktop implementation (lucarne + lucarne-theme)

Branch: `review/gui-win95` (base `f922da6e`, 2026-12-24)
Scope: `workspace/components/lucarne/**`, `workspace/components/lucarne-theme/**`,
`tools/gen_win95_font.py`, `assets/win95/**`. The earlier perf/security review
(`docs/reviews/perf-sec-gui.md`) already covered the compositor/kernel layers;
this one is the product-level review of the Win95 theme and its desktop wiring.

## Findings

| id | sev | location | finding | status |
|----|-----|----------|---------|--------|
| W1 | Medium | `lucarne/src/desktop.rs:789` vs `:1513` | Taskbar paints at most 5 window entries (fixed array), but `pointer_press` hit-tested **every** window. On 1600x1200 the invisible entries 6..8 had rects before the clock: clicking the empty taskbar there restored/focused an unpainted window instead of opening the switcher. | **Fixed** in `33c2b50f`: `lucarne_core::geom::PANEL_MAX_ENTRIES` + `panel_entry_count()` shared by painter and hit-test; host test `panel_entry_count_matches_the_painted_array`. |
| W2 | Low | `lucarne/src/desktop.rs:576` | `switch_workspace_inner` focused `wins.len()-1` even when that top window was minimized: the taskbar marked a hidden window active and `terminal_focused` had to guard against it. | **Fixed**: `top_visible()` picks the topmost non-minimized window (also used by W3). |
| W3 | Low | `lucarne/src/desktop.rs:612,629` | Closing or minimizing the focused window set `focus = None` even with other windows visible. | **Fixed**: focus falls to the topmost remaining visible window. |
| W4 | Low (refactor) | `lucarne/src/desktop.rs:1536-1540` | `win95::paint_panel` painted desktop button 0 active; `paint_frame` then overpainted the four buttons with the real active workspace. Correct on screen but two passes and a duplicated painting rule. | **Fixed**: `Theme::paint_panel` takes `active_desktop: usize`; Win95 paints the real state once (Serenity/CDE ignore it). Test `panel_marks_the_active_desktop_button_sunken` covers each active 0..3. |
| W5 | Medium (perf) | `lucarne-theme/src/win95.rs:207` | Every opaque fill went through `Target::put` once per pixel (bounds checks + LE byte copy each): the 1600x1200 backdrop gradient alone cost ~1.9 M `put` calls per full repaint, on a desktop that repaints the full frame per event. | **Fixed**: new `Target::fill_span` primitive (default loops `put`; `Canvas` and test targets override with a span fill). `fill_rect`, `hline` and the vertical gradient washes use it. Host measure (same machine, 20-frame loop, backdrop + icons + panel + one window frame): **27.76 ms -> 5.77 ms per frame (4.8x)**. Test `opaque_fills_use_row_spans_not_per_pixel_puts` asserts one span per gradient row and no per-pixel puts. |
| W6 | Note (design) | `win95.rs` palette / `paint_drop_shadow`, `draw_text_aa` | Deviations from the brief ("sobre", no soft shadows, 8x16 bitmap font): drop shadows with alpha bands, hover/face vertical gradients, a teal-to-deep-blue desktop gradient, and anti-aliased **DejaVu Sans** text (a GNOME default typeface) rasterized to two 8-bit atlases. Assets vendor both TTFs (1.5 MB) plus a Pillow generator (`tools/gen_win95_font.py`). Everything is documented and licenced (`assets/win95/fonts/README.md`, `LICENSE.txt`). | **Not changed** (deliberate look decision, not a defect). If "jamais GNOME" is strict: drop the vendored TTFs (regeneration-only input), keep the atlases, and consider a bitmap UI face. |
| W7 | Note | `win95.rs:1337` `paint_text_field` | Text field body uses `text::draw_text_clipped` (8x16 bitmap) and an 8 px caret advance, while labels/titles use the proportional AA font. Consistent within the field (caret matches glyphs) but two typefaces are mixed in the gallery window. | Not changed. |
| W8 | Note | `win95.rs:1372` `scrollbar_thumb_rect` | With `page <= 0` the thumb height clamps to its minimum; with a track shorter than the two 16 px arrows the arrows are clipped to the track. No panic (covered by `scrollbar_small_tracks_do_not_panic`). | Accepted edge behavior. |

## Verification (worktree `wt-gui-win95`)

```
cargo test  -p lucarne-theme -p lucarne   -> 51 passed (49 + 2 new), 7 passed (6 + 1 new)
cargo check -p lucarne --target x86_64-unknown-none -> exit 0
cargo fmt --check -p lucarne -p lucarne-theme       -> exit 0
```
No QEMU/boot run: pixels, hit-testing and feel on the target stay unverified.
