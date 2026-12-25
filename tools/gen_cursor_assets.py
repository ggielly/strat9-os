#!/usr/bin/env python3
"""Generate the 16x16 pointer cursor assets and Rust tables.

Everything produced here is *drawn for this repository* by hand, from ASCII-art
grids, and is released under GPL-3.0-or-later (see assets/win95/README.md).
No third-party or vendor resource (cursor, bitmap or icon) is embedded.

Byte format: one byte per pixel, `0` transparent, `1` black outline, `2` white
fill. Shapes 0..=2 keep the existing Vasistas art verbatim so the on-screen
pointer does not regress visually.

Outputs:
  workspace/components/vasistas/src/cursor_assets.rs
      protocol cursor tables (`CURSOR_COUNT`, `CURSOR_HOTSPOTS`,
      `CURSOR_SHAPES`) for the compositor.
  workspace/components/lucarne-theme/src/cursor_assets.rs
      named theme cursor tables for all fourteen shapes.
  workspace/components/lucarne-theme/assets/win95/cursors/<name>.rgba
      raw RGBA8888 16x16 files for all fourteen cursor names.

Usage:  python3 tools/gen_cursor_assets.py
"""

import os

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
VASISTAS_RS = os.path.join(
    ROOT, "workspace", "components", "vasistas", "src", "cursor_assets.rs"
)
THEME_RS = os.path.join(
    ROOT, "workspace", "components", "lucarne-theme", "src", "cursor_assets.rs"
)
CURSOR_DIR = os.path.join(
    ROOT, "workspace", "components", "lucarne-theme", "assets", "win95", "cursors"
)

# ---------------------------------------------------------------------------
# 16x16 cursor art.  Each row is exactly 16 characters:
# '.' transparent, '1' black outline, '2' white fill.
# ---------------------------------------------------------------------------

# 0: default arrow (existing Vasistas shape 0, tip at (1, 1)).
ARROW = [
    "2200000000000000",
    "2120000000000000",
    "2112000000000000",
    "2111200000000000",
    "2111120000000000",
    "2111112000000000",
    "2111111200000000",
    "2111111120000000",
    "2111111112000000",
    "2111112222000000",
    "2112112000000000",
    "2120211200000000",
    "2200211200000000",
    "0000021120000000",
    "0000021120000000",
    "0000002200000000",
]

# 1: text ibeam (existing Vasistas shape 1, caret column 7).
IBEAM = [
    "0000000000000000",
    "0000000121000000",
    "0000000121000000",
    "0000000121000000",
    "0000000121000000",
    "0000000121000000",
    "0000000121000000",
    "0000000121000000",
    "0000000121000000",
    "0000000121000000",
    "0000000121000000",
    "0000000121000000",
    "0000000121000000",
    "0000000121000000",
    "0000000121000000",
    "0000000000000000",
]

# 2: pointer hand (existing Vasistas shape 2, fingertip at (6, 0)).
HAND = [
    "0000001000000000",
    "0000001100000000",
    "0000012100000000",
    "0000012100000000",
    "0000012100000000",
    "0001112111000000",
    "0012222221000000",
    "0012222222100000",
    "0122222222100000",
    "0122222222100000",
    "0122222222100000",
    "0122222221000000",
    "0012210121000000",
    "0012210121000000",
    "0011100111000000",
    "0000000000000000",
]

# 7: wait/busy hourglass (existing theme art, hotspot (7, 7)).
WAIT = [
    "1111111111111111",
    "0222222222222220",
    "0012222222222100",
    "0001222222221000",
    "0000122222210000",
    "0000012222100000",
    "0000001221000000",
    "0000000110000000",
    "0000000110000000",
    "0000001221000000",
    "0000012222100000",
    "0000122222210000",
    "0001222222221000",
    "0012222222222100",
    "0222222222222220",
    "1111111111111111",
]

# 3: horizontal resize (left-right double arrow), hotspot (7, 7).
RESIZE_H = [
    "................",
    "................",
    "................",
    "................",
    "...1........1...",
    "..11........11..",
    ".12211111111221.",
    "1222222222222221",
    ".12211111111221.",
    "..11........11..",
    "...1........1...",
    "................",
    "................",
    "................",
    "................",
    "................",
]

# 4: vertical resize (up-down double arrow), transpose of RESIZE_H.
RESIZE_V = ["".join(row[col] for row in RESIZE_H) for col in range(16)]

# 5: diagonal resize NW-SE (top-left / bottom-right double arrow).
RESIZE_NWSE = [
    "11111111........",
    "1222221.........",
    "122221..........",
    "12221...........",
    "1221221.........",
    "12112221........",
    "110012221.......",
    "1000012221......",
    "......12221....1",
    ".......12221..11",
    "........12221121",
    ".........1221221",
    "..........112221",
    "..........122221",
    ".........1222221",
    "........11111111",
]

# 6: diagonal resize NE-SW (top-right / bottom-left double arrow).
RESIZE_NESW = [row[::-1] for row in RESIZE_NWSE]

# 8: move (four-way arrow / X11 fleur), hotspot (7, 7).
MOVE = [
    ".......11.......",
    "......1221......",
    ".....122221.....",
    "....12222221....",
    "...1...22...1...",
    "..11...22...11..",
    ".12211122111221.",
    "1222222222222221",
    ".12211122111221.",
    "..11...22...11..",
    "...1...22...1...",
    "....12222221....",
    ".....122221.....",
    "......1221......",
    ".......11.......",
    "................",
]

# 9: crosshair (precision), hotspot (7, 7).
CROSSHAIR = [
    "......1221......",
    "......1221......",
    "......1221......",
    "......1221......",
    "......1221......",
    "......1221......",
    "......1221......",
    "1111112222111111",
    "1111112222111111",
    "......1221......",
    "......1221......",
    "......1221......",
    "......1221......",
    "......1221......",
    "......1221......",
    "......1221......",
]

# 10: not-allowed (circle with slash), hotspot (7, 7).
NOT_ALLOWED = [
    ".....111111.....",
    "...1111111111...",
    "..111222222111..",
    ".11122222222111.",
    ".11212222222211.",
    "1122212222222211",
    "1122221222222211",
    "1122222122222211",
    "1122222212222211",
    "1122222221222211",
    "1122222222122211",
    ".11222222221211.",
    ".11122222222111.",
    "..111222222111..",
    "...1111111111...",
    ".....111111.....",
]

# 11: help (arrow with question mark), hotspot like the arrow (1, 1).
HELP = [
    "2200000000011110",
    "2120000000122221",
    "2112000000122221",
    "2111200000111221",
    "2111120000001221",
    "2111112000012210",
    "2111111200012210",
    "2111111120001100",
    "2111111112012210",
    "2111112222012210",
    "2112112000000000",
    "2120211200000000",
    "2200211200000000",
    "0000021120000000",
    "0000021120000000",
    "0000002200000000",
]

# 12: grab / open hand, hotspot open palm centre (7, 7).
GRAB = [
    "................",
    "...121.121.121..",
    "...121.121.121..",
    "...121.121.121..",
    "...121.121.121..",
    "...121.121.121..",
    "..1121112111211.",
    ".12222222222221.",
    "1222222222222221",
    "1222222222222221",
    "1222222222222221",
    "1222222222222221",
    ".12222222222221.",
    "..1222222222221.",
    "...12222222221..",
    "....111111111...",
]

# 13: grabbing / closed hand, hotspot closed palm centre (7, 7).
GRABBING = [
    "................",
    "................",
    "....11111111....",
    "...1222222221...",
    "..112222222211..",
    ".12122222222121.",
    ".12222222222221.",
    "1122222222222221",
    "1222222222222221",
    "1222222222222221",
    ".12222222222221.",
    ".12222222222221.",
    "..122222222221..",
    "...1222222221...",
    "....11111111....",
    "................",
]


def to_bytes(art):
    assert len(art) == 16, len(art)
    for row in art:
        assert len(row) == 16, (row, len(row))
    return [[0 if ch == "." else int(ch) for ch in row] for row in art]


def to_rgba(table):
    out = bytearray()
    for row in table:
        for style in row:
            if style == 0:
                out += b"\x00\x00\x00\x00"
            elif style == 1:
                out += b"\x00\x00\x00\xff"
            else:
                out += b"\xff\xff\xff\xff"
    return bytes(out)


GPL_HEADER = """/*
 * This file is part of strat9-os.
 *
 * strat9-os is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * strat9-os is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with strat9-os. If not, see <https://www.gnu.org/licenses/>.
 *
 * Website: https://www.strat9-os.org
 * Repository: https://github.com/strat9-os/strat9-os
 *
 * Copyright (C) 2023-26 Guillaume Gielly
 */
"""


def format_table(table, indent):
    row_pad = " " * indent
    lines = []
    for row in table:
        lines.append(row_pad + "[" + ", ".join(str(v) for v in row) + "],")
    return "\n".join(lines)


def write_file(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="ascii", newline="\n") as f:
        f.write(text)


def gen_vasistas(shapes, hotspots):
    names = [
        "default arrow",
        "text ibeam",
        "pointer hand",
        "resize horizontal",
        "resize vertical",
        "resize NW-SE",
        "resize NE-SW",
        "wait/busy",
        "move",
        "crosshair",
        "not-allowed",
        "help",
        "grab/open hand",
        "grabbing/closed hand",
    ]
    out = [GPL_HEADER]
    out.append("//! Software cursor shapes for the Vasistas compositor.")
    out.append("//!")
    out.append("//! Generated by `tools/gen_cursor_assets.py`; do not edit by hand.")
    out.append("//! One byte per pixel: `0` transparent, `1` black border, `2` white fill.")
    out.append("")
    out.append("/// Number of cursor shapes (`CURSOR_SHAPE_DEFAULT..=CURSOR_SHAPE_MAX`).")
    out.append("pub const CURSOR_COUNT: usize = %d;" % len(shapes))
    out.append("")
    out.append("/// Click point of each shape in its 16x16 pixel grid.")
    out.append("pub const CURSOR_HOTSPOTS: [(i32, i32); CURSOR_COUNT] = [")
    for x, y in hotspots:
        out.append("    (%d, %d)," % (x, y))
    out.append("];")
    out.append("")
    out.append("/// One 16x16 table per shape: 0 default arrow, 1 text ibeam,")
    out.append("/// 2 pointer hand, 3 resize horizontal, 4 resize vertical,")
    out.append("/// 5 resize NW-SE, 6 resize NE-SW, 7 wait/busy, 8 move,")
    out.append("/// 9 crosshair, 10 not-allowed, 11 help, 12 grab, 13 grabbing.")
    out.append("pub const CURSOR_SHAPES: [[[u8; 16]; 16]; CURSOR_COUNT] = [")
    for index, (name, table) in enumerate(zip(names, shapes)):
        out.append("    // %d: %s." % (index, name))
        out.append("    [")
        out.append(format_table(table, 8))
        out.append("    ],")
    out.append("];")
    out.append("")
    write_file(VASISTAS_RS, "\n".join(out))


def gen_theme(tables, hotspots):
    out = [GPL_HEADER]
    out.append("//! Named pointer cursor tables for the themes.")
    out.append("//!")
    out.append("//! Generated by `tools/gen_cursor_assets.py`; do not edit by hand.")
    out.append("//! One byte per pixel: `0` transparent, `1` black border, `2` white fill.")
    out.append("")
    for name, table in tables:
        label = name.removeprefix("CURSOR_").lower().replace("_", " ")
        out.append("/// 16x16 %s cursor." % label)
        out.append("pub const %s: [[u8; 16]; 16] = [" % name)
        out.append(format_table(table, 4))
        out.append("];")
        out.append("")
    out.append("/// Hotspots for the tables above, in declaration order.")
    out.append("pub const CURSOR_HOTSPOTS: [(i32, i32); %d] = [" % len(hotspots))
    for x, y in hotspots:
        out.append("    (%d, %d)," % (x, y))
    out.append("];")
    out.append("")
    write_file(THEME_RS, "\n".join(out))


def main():
    arrow = to_bytes(ARROW)
    ibeam = to_bytes(IBEAM)
    hand = to_bytes(HAND)
    wait = to_bytes(WAIT)
    resize_h = to_bytes(RESIZE_H)
    resize_v = to_bytes(RESIZE_V)
    resize_nwse = to_bytes(RESIZE_NWSE)
    resize_nesw = to_bytes(RESIZE_NESW)
    move = to_bytes(MOVE)
    crosshair = to_bytes(CROSSHAIR)
    not_allowed = to_bytes(NOT_ALLOWED)
    help_cursor = to_bytes(HELP)
    grab = to_bytes(GRAB)
    grabbing = to_bytes(GRABBING)

    vasistas_shapes = [
        arrow,
        ibeam,
        hand,
        resize_h,
        resize_v,
        resize_nwse,
        resize_nesw,
        wait,
        move,
        crosshair,
        not_allowed,
        help_cursor,
        grab,
        grabbing,
    ]
    vasistas_hotspots = [
        (1, 1),
        (7, 1),
        (6, 0),
        (7, 7),
        (7, 7),
        (7, 7),
        (7, 7),
        (7, 7),
        (7, 7),
        (7, 7),
        (7, 7),
        (1, 1),
        (7, 7),
        (7, 7),
    ]
    gen_vasistas(vasistas_shapes, vasistas_hotspots)

    theme_tables = [
        ("CURSOR_ARROW", arrow),
        ("CURSOR_IBEAM", ibeam),
        ("CURSOR_WAIT", wait),
        ("CURSOR_HAND", hand),
        ("CURSOR_RESIZE_H", resize_h),
        ("CURSOR_RESIZE_V", resize_v),
        ("CURSOR_RESIZE_NWSE", resize_nwse),
        ("CURSOR_RESIZE_NESW", resize_nesw),
        ("CURSOR_MOVE", move),
        ("CURSOR_CROSSHAIR", crosshair),
        ("CURSOR_NOT_ALLOWED", not_allowed),
        ("CURSOR_HELP", help_cursor),
        ("CURSOR_GRAB", grab),
        ("CURSOR_GRABBING", grabbing),
    ]

    theme_hotspots = [
        (1, 1),
        (7, 1),
        (7, 7),
        (6, 0),
        (7, 7),
        (7, 7),
        (7, 7),
        (7, 7),
        (7, 7),
        (7, 7),
        (7, 7),
        (1, 1),
        (7, 7),
        (7, 7),
    ]
    gen_theme(theme_tables, theme_hotspots)

    files = {
        "arrow": arrow,
        "ibeam": ibeam,
        "wait": wait,
        "hand": hand,
        "resize-h": resize_h,
        "resize-v": resize_v,
        "resize-nwse": resize_nwse,
        "resize-nesw": resize_nesw,
        "move": move,
        "crosshair": crosshair,
        "not-allowed": not_allowed,
        "help": help_cursor,
        "grab": grab,
        "grabbing": grabbing,
    }
    for name, table in files.items():
        path = os.path.join(CURSOR_DIR, "%s.rgba" % name)
        write_file_rgba(path, to_rgba(table))

    print(
        "wrote %d Vasistas shapes, %d theme tables and %d RGBA cursor files"
        % (len(vasistas_shapes), len(theme_tables), len(files))
    )


def write_file_rgba(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(data)


if __name__ == "__main__":
    main()
