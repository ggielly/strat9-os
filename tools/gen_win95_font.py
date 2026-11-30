#!/usr/bin/env python3
"""Rasterize the open-source UI font for the lucarne-theme `Win95` theme.

The `Win95` theme ships a proportional, anti-aliased UI font (DejaVu Sans,
Bitstream Vera / DejaVu license) as two 8-bit alpha atlases — regular and bold
— covering printable ASCII 32..126. This script is the only thing that needs
Pillow + FreeType; the theme crate itself stays `no_std`, dependency-free and
allocation-free (`include_bytes!` only).

Outputs (written under `workspace/components/lucarne-theme/assets/win95/fonts/`):

  dejavu_sans_13.bin        8-bit alpha atlas, regular (row-major)
  dejavu_sans_13_bold.bin   8-bit alpha atlas, bold

and it prints the Rust constants + per-glyph tables to paste into
`workspace/components/lucarne-theme/src/win95_assets.rs` (the crate keeps no
TTF/PNG decoder; the atlas is `include_bytes!` and the metrics are a const
table).

Atlas layout (both variants share one grid so the constants are common):

  * `cell_w x cell_h` fixed cell per glyph, `FONT_COLS` cells per row.
  * Glyph `g` (char 32+g) lives in cell `(g % COLS, g // COLS)`.
  * Ink is drawn with its pen origin at `(FONT_PEN_X, FONT_PEN_Y)` inside the
    cell, so a negative left side bearing still fits.
  * Per glyph: `advance` (px, proportional), `lsb` (signed left bearing),
    `top` (ink top relative to the line top), `w`, `h`.
  * `FONT_ASCENT` / `FONT_DESCENT` come from FreeType; the baseline is
    `FONT_ASCENT` pixels below the line top.

Usage:

  python3 tools/gen_win95_font.py [--font REGULAR.ttf] [--bold BOLD.ttf]
"""

import argparse
import hashlib
import math
import os

from PIL import Image, ImageDraw, ImageFont

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
OUT_DIR = os.path.join(
    ROOT, "workspace", "components", "lucarne-theme", "assets", "win95", "fonts"
)

DEFAULT_REGULAR = r"C:/Windows/Fonts/DejaVuSans.ttf"
DEFAULT_BOLD = r"C:/Windows/Fonts/DejaVuSans-Bold.ttf"

SIZE = 13          # UI size in px (~12-13 px)
PEN_X = 2          # left margin inside a cell (AA bleed)
PEN_Y = 2          # top margin inside a cell (AA bleed)
COLS = 19          # 95 glyphs -> exactly 5 rows

FIRST = 0x20
LAST = 0x7E
COUNT = LAST - FIRST + 1  # 95


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def glyph_metrics(font):
    """Return (advance, lsb, top, w, h) per glyph, plus the ink mask."""
    asc, desc = font.getmetrics()
    metrics = []
    masks = []
    for c in range(FIRST, LAST + 1):
        ch = chr(c)
        advance = int(round(font.getlength(ch)))
        bbox = font.getbbox(ch)
        if bbox is None or c == 0x20:
            # Space (or a char with no ink): advance only.
            metrics.append((advance, 0, 0, 0, 0))
            masks.append(None)
            continue
        x0, y0, x1, y1 = bbox
        w = x1 - x0
        h = y1 - y0
        # Render the single glyph with its pen at (0, 0) = left-ascender.
        img = Image.new("L", (max(w, 1), max(h, 1)), 0)
        d = ImageDraw.Draw(img)
        d.text((-x0, -y0), ch, font=font, fill=255)
        metrics.append((advance, x0, y0, w, h))
        masks.append(img)
    return asc, desc, metrics, masks


def build_atlas(metrics, masks, cell_w, cell_h):
    rows = (COUNT + COLS - 1) // COLS
    atlas = Image.new("L", (cell_w * COLS, cell_h * rows), 0)
    for g in range(COUNT):
        if masks[g] is None:
            continue
        _, lsb, top, w, h = metrics[g]
        col = g % COLS
        row = g // COLS
        ox = col * cell_w + PEN_X + lsb
        oy = row * cell_h + PEN_Y + top
        atlas.paste(masks[g], (ox, oy))
    return atlas


def emit_rust(name, asc, desc, cell_w, cell_h, metrics):
    lines = []
    lines.append(f"pub const FONT_{name}_GLYPHS: [FontGlyph; {COUNT}] = [")
    for advance, lsb, top, w, h in metrics:
        lines.append(
            f"    FontGlyph {{ advance: {advance}, lsb: {lsb}, top: {top}, w: {w}, h: {h} }},"
        )
    lines.append("];")
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--font", default=DEFAULT_REGULAR)
    ap.add_argument("--bold", default=DEFAULT_BOLD)
    args = ap.parse_args()

    regular = ImageFont.truetype(args.font, SIZE)
    bold = ImageFont.truetype(args.bold, SIZE)

    ra, rd, r_metrics, r_masks = glyph_metrics(regular)
    ba, bd, b_metrics, b_masks = glyph_metrics(bold)

    asc = max(ra, ba)
    desc = max(rd, bd)

    max_adv = max(m[0] for m in r_metrics + b_metrics)
    min_x0 = min(m[1] for m in r_metrics + b_metrics)
    max_w = max(m[3] for m in r_metrics + b_metrics)
    max_h = max(m[4] for m in r_metrics + b_metrics)
    max_bottom = max(m[2] + m[4] for m in r_metrics + b_metrics)

    cell_w = max_adv + 2 * PEN_X + max(0, -min_x0)
    cell_h = asc + desc + 2 * PEN_Y
    rows = (COUNT + COLS - 1) // COLS

    r_atlas = build_atlas(r_metrics, r_masks, cell_w, cell_h)
    b_atlas = build_atlas(b_metrics, b_masks, cell_w, cell_h)

    os.makedirs(OUT_DIR, exist_ok=True)
    r_path = os.path.join(OUT_DIR, "dejavu_sans_13.bin")
    b_path = os.path.join(OUT_DIR, "dejavu_sans_13_bold.bin")
    with open(r_path, "wb") as f:
        f.write(r_atlas.tobytes())
    with open(b_path, "wb") as f:
        f.write(b_atlas.tobytes())

    r_bytes = os.path.getsize(r_path)
    b_bytes = os.path.getsize(b_path)

    print("// ---- generated by tools/gen_win95_font.py (do not edit by hand) ----")
    print(f"pub const FONT_ATLAS_W: u32 = {cell_w * COLS};")
    print(f"pub const FONT_ATLAS_H: u32 = {cell_h * rows};")
    print(f"pub const FONT_CELL_W: u32 = {cell_w};")
    print(f"pub const FONT_CELL_H: u32 = {cell_h};")
    print(f"pub const FONT_COLS: u32 = {COLS};")
    print(f"pub const FONT_ROWS: u32 = {rows};")
    print(f"pub const FONT_PEN_X: i32 = {PEN_X};")
    print(f"pub const FONT_PEN_Y: i32 = {PEN_Y};")
    print(f"pub const FONT_ASCENT: u32 = {asc};")
    print(f"pub const FONT_DESCENT: u32 = {desc};")
    print()
    print(emit_rust("REGULAR", asc, desc, cell_w, cell_h, r_metrics))
    print()
    print(emit_rust("BOLD", asc, desc, cell_w, cell_h, b_metrics))
    print()
    print(f"// atlas: regular {r_bytes} B, bold {b_bytes} B "
          f"(cell {cell_w}x{cell_h}, {COLS}x{rows})")
    print(f"// regular sha256 {sha256(args.font)}")
    print(f"// bold    sha256 {sha256(args.bold)}")
    print(f"// max_adv {max_adv}, min_x0 {min_x0}, max_w {max_w}, "
          f"max_h {max_h}, max_bottom {max_bottom}")


if __name__ == "__main__":
    main()
