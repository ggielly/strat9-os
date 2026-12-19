# UI font for the `Win95` theme — DejaVu Sans

The `Win95` theme renders its titles, menus, taskbar, clock, start menu and
icon labels with a **proportional, anti-aliased** font instead of the shared
8x16 bitmap (which Serenity and CDE keep using). The font is **DejaVu Sans**
(Bitstream Vera / DejaVu license), rasterized once into an 8-bit alpha atlas
by `tools/gen_win95_font.py`.

| path | content |
| --- | --- |
| `dejavu_sans_13.bin` | 8-bit alpha atlas, regular, ASCII 32..126 (37905 B) |
| `dejavu_sans_13_bold.bin` | 8-bit alpha atlas, bold, ASCII 32..126 (37905 B) |
| `DejaVuSans.ttf` | vendored source font (757076 B) |
| `DejaVuSans-Bold.ttf` | vendored source font (705684 B) |
| `LICENSE.txt` | Bitstream Vera / DejaVu license text + SHA-256 + download URL |

The atlas is a grid of `19 x 21`-px cells (19 columns x 5 rows) holding the 95
printable ASCII glyphs. Each glyph has a proportional `advance`, a signed left
`lsb`, an ink `top`, and ink `w`/`h`; the baseline is `13` px below the line
top (`ascent 13`, `descent 4`). The theme crate decodes nothing: the `.bin`
files are `include_bytes!` and the metrics are the const `FONT_GLYPHS` /
`FONT_BOLD_GLYPHS` tables generated into `src/win95_assets.rs`.

Regenerate with (requires Pillow + FreeType):

    python3 tools/gen_win95_font.py [--font REGULAR.ttf] [--bold BOLD.ttf]

The default font paths are the Windows `C:/Windows/Fonts/DejaVuSans.ttf` and
`DejaVuSans-Bold.ttf`; pass `--font`/`--bold` to point at another copy. The
generator prints the Rust constants and glyph tables to paste into
`win95_assets.rs`.

Upstream (canonical, DejaVu 2.37 TTF bundle):

    https://github.com/dejavu-fonts/dejavu-fonts/releases/download/version_2_37/dejavu-fonts-ttf-2.37.tar.bz2
