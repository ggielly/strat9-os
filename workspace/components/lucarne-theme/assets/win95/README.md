# Assets for the `Win95` theme

Everything in this directory is **drawn for this repository** and released under
GPL-3.0-or-later (matching the workspace). No Microsoft resource (icon, cursor,
bitmap or font) is embedded: the shapes are original, low-resolution evocations
of the Windows 95 look, not copies of shipped artwork.

| path | content |
| --- | --- |
| `icons/terminal{16,32}.rgba` | RGBA8888, terminal screen with a `>` prompt |
| `icons/file-manager{16,32}.rgba` | RGBA8888, yellow folder |
| `icons/recycle-bin{16,32}.rgba` | RGBA8888, grey waste bin |
| `icons/settings{16,32}.rgba` | RGBA8888, white gear |
| `icons/help{16,32}.rgba` | RGBA8888, yellow circle with a `?` |
| `icons/generic{16,32}.rgba` | RGBA8888, blank document |
| `icons/start{16,32}.rgba` | RGBA8888, generic four-pane window logo (not the Microsoft flag) |
| `wallpaper/checker.rgba` | RGBA8888, 4x4 tile: two-teal 2px checker (`0x008080` / `0x007878`) — legacy, the desktop is now a gradient |
| `fonts/` | DejaVu Sans UI font: 8-bit alpha atlases + vendored `.ttf` + `LICENSE.txt` (see `fonts/README.md`) |

The 16x16 icons are the window/title-bar icons; the 32x32 icons are the desktop
icons and are a 2x nearest-neighbour upscale of the 16x16 art. All of them are
drawn pixel by pixel from ASCII-art grids by `tools/gen_win95_assets.py`, which
writes raw RGBA8888 rows so the theme crate stays dependency-free
(`include_bytes!` only, no PNG decoder).

The pointer cursors (arrow, ibeam, wait, hand) are **not** image files: they are
Rust `[[u8; 16]; 16]` tables in `src/win95_assets.rs` (0 transparent, 1 black,
2 white outline), drawn for this repository by the same hand.
