#!/usr/bin/env python3
"""Generate the pixel-art assets for the lucarne-theme `Win95` theme.

Everything produced here is *drawn for this repository* by hand, from ASCII-art
grids, and is released under GPL-3.0-or-later (see assets/win95/README.md).
No Microsoft resource (icon, cursor, bitmap or font) is embedded: the shapes
are original, low-resolution evocations of the Windows 95 look, not copies of
shipped artwork. The "start" logo is a generic four-pane window, not the
Microsoft flag.

Outputs (RGBA8888, top-down rows, one byte per channel):
  assets/win95/icons/<name>16.rgba   16x16 window icons
  assets/win95/icons/<name>32.rgba   32x32 desktop icons (2x nearest-neighbour
                                     upscale of the 16x16 art)
  assets/win95/wallpaper/checker.rgba 4x4 two-teal checker (2px blocks)

Usage:  python3 tools/gen_win95_assets.py
"""

import os

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
ICON_DIR = os.path.join(ROOT, "workspace", "components", "lucarne-theme", "assets", "win95", "icons")
WALL_DIR = os.path.join(ROOT, "workspace", "components", "lucarne-theme", "assets", "win95", "wallpaper")

# Character -> RGB.  None is a fully transparent pixel.
PAL = {
    ".": None,
    "k": (0x00, 0x00, 0x00),
    "K": (0x40, 0x40, 0x40),
    "G": (0x80, 0x80, 0x80),
    "L": (0xC0, 0xC0, 0xC0),
    "w": (0xFF, 0xFF, 0xFF),
    "n": (0x00, 0x00, 0x80),
    "b": (0x00, 0x00, 0xFF),
    "c": (0x10, 0x84, 0xD0),
    "y": (0xFF, 0xFF, 0x00),
    "Y": (0xFF, 0xD7, 0x00),
    "r": (0xFF, 0x00, 0x00),
    "g": (0x00, 0x80, 0x00),
    "m": (0xFF, 0x00, 0xFF),
}

# ---------------------------------------------------------------------------
# 16x16 window icons (ASCII art)
# ---------------------------------------------------------------------------

TERMINAL = [
    "GGGGGGGGGGGGGGGG",
    "GkkkkkkkkkkkkkkG",
    "GkkkkkkkkkkkkkkG",
    "GwwkkkkkkkkkkkkG",
    "GkkkkkkkkkkkkkkG",
    "GkggggggggkkkkkG",
    "GkggggkkkkkkkkkG",
    "GkggggggggggkkkG",
    "GkkkkkkkkkkkkkkG",
    "GkgggggggggggggG",
    "GkgggkkkkkkkkkkG",
    "GkggggggggggkkkG",
    "GkkkkkkkkkkkkkkG",
    "GkkkkkkkkkkkkkkG",
    "GkkkkkkkkkkkkkkG",
    "GGGGGGGGGGGGGGGG",
]

FILE_MANAGER = [
    "................",
    "................",
    "................",
    "................",
    "..yyyyyyyyyyy...",
    ".yyyyyyyyyyyyyyy",
    "yyyyyyyyyyyyyyyy",
    "ywwwwwwwwwwwwwwy",
    "ywwwwwwwwwwwwwwy",
    "ywwwwwwwwwwwwwwy",
    "ywwwwwwwwwwwwwwy",
    "ywwwwwwwwwwwwwwy",
    "ywwwwwwwwwwwwwwy",
    "yyyyyyyyyyyyyyyy",
    "yyyyyyyyyyyyyyyy",
    "................",
]

RECYCLE_BIN = [
    "................",
    "................",
    "..GGGGGGGGGGGG..",
    "..GKKKKKKKKKKG..",
    "................",
    "..KKKKKKKKKKKK..",
    "..KwwwwwwwwwwK..",
    "..KwwwwwwwwwwK..",
    "..KwwwwwwwwwwK..",
    "..KwwwwwwwwwwK..",
    "..KwwwwwwwwwwK..",
    "..KwwwwwwwwwwK..",
    "..KwwwwwwwwwwK..",
    "..KKKKKKKKKKKK..",
    "..KKKKKKKKKKKK..",
    "................",
]

SETTINGS = [
    "....wwwwwwww....",
    "..wwwwwwwwwwww..",
    "..ww..wwww..ww..",
    "www..wwwwww..www",
    "wwwwwwwwwwwwwwww",
    "wwwwwkkkkkkwwwww",
    "wwwwkwwwwwwkwwww",
    "wwwwkwwwwwwkwwww",
    "wwwwwkkkkkkwwwww",
    "wwwwwwwwwwwwwwww",
    "www..wwwwww..www",
    "..ww..wwww..ww..",
    "..wwwwwwwwwwww..",
    "....wwwwwwww....",
    "................",
    "................",
]

HELP = [
    "................",
    "................",
    "...yyyyyyyyyy...",
    "..yyyyyyyyyyyy..",
    ".yyykkkkkkkkyyy.",
    ".yyykwwwwwkkyyy.",
    ".yyykwwwwwkkyyy.",
    "..yyykkkkkkyyy..",
    "....yyykkkyyy...",
    ".....yyykkyy....",
    "......yyyy......",
    ".....yyyy.......",
    ".....yyyy.......",
    "................",
    "................",
    "................",
]

GENERIC = [
    "................",
    "................",
    "..wwwwwwwwwwww..",
    "..wLLLLLLLLLLw..",
    "..wLLLLLLLLLLw..",
    "..wLLLLLLLLLLw..",
    "..wLLLLLLLLLLw..",
    "..wLLLLLLLLLLw..",
    "..wLLLLLLLLLLw..",
    "..wLLLLLLLLLLw..",
    "..wLLLLLLLLLLw..",
    "..wLLLLLLLLLLw..",
    "..wLLLLLLLLLLw..",
    "..wwwwwwwwwwww..",
    "................",
    "................",
]

START_LOGO = [
    "................",
    "................",
    "................",
    "...rrrrrrgggg...",
    "...rrrrrrgggg...",
    "...rrrrrrgggg...",
    "...rrrrrrgggg...",
    "...bbbbbbYYYY...",
    "...bbbbbbYYYY...",
    "...bbbbbbYYYY...",
    "...bbbbbbYYYY...",
    "................",
    "................",
    "................",
    "................",
    "................",
]

ICONS_16 = {
    "terminal": TERMINAL,
    "file-manager": FILE_MANAGER,
    "recycle-bin": RECYCLE_BIN,
    "settings": SETTINGS,
    "help": HELP,
    "generic": GENERIC,
    "start": START_LOGO,
}


def art_to_rgba(rows, pal):
    height = len(rows)
    width = len(rows[0])
    out = bytearray()
    for row in rows:
        assert len(row) == width, (row, width)
        for ch in row:
            rgb = pal[ch]
            if rgb is None:
                out += b"\x00\x00\x00\x00"
            else:
                out += bytes((rgb[0], rgb[1], rgb[2], 0xFF))
    return bytes(out), width, height


def scale2(rgba, w, h):
    """2x nearest-neighbour upscale."""
    out = bytearray()
    for y in range(h):
        row = bytearray()
        for x in range(w):
            off = (y * w + x) * 4
            px = rgba[off : off + 4]
            row += px + px
        out += row + row
    return bytes(out), w * 2, h * 2


def write_rgba(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(data)


def main():
    for name, art in ICONS_16.items():
        rgba, w, h = art_to_rgba(art, PAL)
        assert (w, h) == (16, 16), (name, w, h)
        write_rgba(os.path.join(ICON_DIR, f"{name}16.rgba"), rgba)
        big, bw, bh = scale2(rgba, w, h)
        assert (bw, bh) == (32, 32)
        write_rgba(os.path.join(ICON_DIR, f"{name}32.rgba"), big)

    # Two-teal 2px checker (4x4 tile: 2x2 blocks of 0x008080 / 0x007878).
    teal = (0x00, 0x80, 0x80)
    dark = (0x00, 0x78, 0x78)
    checker = bytearray()
    for by in range(2):
        for bx in range(2):
            color = teal if (bx + by) % 2 == 0 else dark
            px = bytes((color[0], color[1], color[2], 0xFF))
            # 2x2 block of the same colour
            row = px + px
            checker += row + row
    write_rgba(os.path.join(WALL_DIR, "checker.rgba"), bytes(checker))
    print("wrote", len(ICONS_16), "icon pairs + checker wallpaper to", ICON_DIR)


if __name__ == "__main__":
    main()
