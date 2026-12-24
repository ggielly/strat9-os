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
| `icons/notepad{16,32}.rgba` | RGBA8888, notepad with blue header and ruled lines |
| `icons/calculator{16,32}.rgba` | RGBA8888, calculator display and keypad |
| `icons/search{16,32}.rgba` | RGBA8888, magnifying glass |
| `icons/task-manager{16,32}.rgba` | RGBA8888, window with green activity bars |
| `icons/image-viewer{16,32}.rgba` | RGBA8888, framed landscape with sun and hills |
| `icons/media-player{16,32}.rgba` | RGBA8888, navy screen with white play triangle |
| `icons/disk-map{16,32}.rgba` | RGBA8888, coloured treemap blocks |
| `icons/shortcuts{16,32}.rgba` | RGBA8888, blue tile with white arrow |
| `icons/notifications{16,32}.rgba` | RGBA8888, yellow bell with red badge |
| `icons/device-manager{16,32}.rgba` | RGBA8888, green circuit board with grey chip |
| `icons/event-viewer{16,32}.rgba` | RGBA8888, page with coloured event dots and lines |
| `icons/disk-management{16,32}.rgba` | RGBA8888, two stacked drive bays |
| `icons/config-editor{16,32}.rgba` | RGBA8888, window with coloured key/value rows |
| `icons/maintenance{16,32}.rgba` | RGBA8888, diagonal wrench |
| `icons/folder{16,32}.rgba` | RGBA8888, yellow folder with paper inset |
| `icons/text-file{16,32}.rgba` | RGBA8888, lined text document |
| `icons/image-file{16,32}.rgba` | RGBA8888, document with a landscape preview |
| `icons/drive{16,32}.rgba` | RGBA8888, hard drive with status LED |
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
