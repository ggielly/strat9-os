# Assets for the SerenityOS (Default/Classic) theme

| path | content |
| --- | --- |
| `icons/terminal.rgba` | RGBA8888, 16x16, from `app-terminal.png` |
| `icons/file-manager.rgba` | RGBA8888, 16x16, from `app-file-manager.png` |
| `icons/window.rgba` | RGBA8888, 16x16, from `window.png` |
| `wallpaper/tile.rgba` | RGBA8888, 8x4, from `Base/res/wallpapers/tile.png` |

Pixels were decoded from the PNGs shipped in the SerenityOS tree
(`Base/res/icons/16x16/`, and `Base/res/wallpapers/` for the wallpaper) with a
zlib/PNG decoder and stored as raw RGBA8888 rows, so the theme crate stays
dependency-free (no PNG decoder, `include_bytes!` only).

Portions derived from SerenityOS (https://serenityos.org), Copyright (c)
2018-2026, the SerenityOS developers. BSD-2-Clause; the notice is reproduced in
`THIRD_PARTY_LICENCES.txt` at the repository root.
