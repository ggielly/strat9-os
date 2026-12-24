/*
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

//! Static assets for the `Win95` theme.
//!
//! Icons are raw RGBA8888 rows (`include_bytes!`, no PNG decoder), drawn for
//! this repository by `tools/gen_win95_assets.py` (see
//! `assets/win95/README.md`). The pointer cursors are Rust tables : one byte
//! per pixel, `0` transparent, `1` black core, `2` white outline : drawn by the
//! same hand. Nothing here comes from a Microsoft resource.

use crate::serenity::Image;

// ---------------------------------------------------------------------------
// 16x16 window icons
// ---------------------------------------------------------------------------

pub const TERMINAL16: &[u8; 1024] = include_bytes!("../assets/win95/icons/terminal16.rgba");
pub const FILE_MANAGER16: &[u8; 1024] = include_bytes!("../assets/win95/icons/file-manager16.rgba");
pub const RECYCLE_BIN16: &[u8; 1024] = include_bytes!("../assets/win95/icons/recycle-bin16.rgba");
pub const SETTINGS16: &[u8; 1024] = include_bytes!("../assets/win95/icons/settings16.rgba");
pub const HELP16: &[u8; 1024] = include_bytes!("../assets/win95/icons/help16.rgba");
pub const GENERIC16: &[u8; 1024] = include_bytes!("../assets/win95/icons/generic16.rgba");
/// Start-button logo (generic four-pane window, not the Microsoft flag).
pub const START16: &[u8; 1024] = include_bytes!("../assets/win95/icons/start16.rgba");
pub const NOTEPAD16: &[u8; 1024] = include_bytes!("../assets/win95/icons/notepad16.rgba");
pub const CALCULATOR16: &[u8; 1024] = include_bytes!("../assets/win95/icons/calculator16.rgba");
pub const SEARCH16: &[u8; 1024] = include_bytes!("../assets/win95/icons/search16.rgba");
pub const TASK_MANAGER16: &[u8; 1024] = include_bytes!("../assets/win95/icons/task-manager16.rgba");
pub const IMAGE_VIEWER16: &[u8; 1024] = include_bytes!("../assets/win95/icons/image-viewer16.rgba");
pub const MEDIA_PLAYER16: &[u8; 1024] = include_bytes!("../assets/win95/icons/media-player16.rgba");
pub const DISK_MAP16: &[u8; 1024] = include_bytes!("../assets/win95/icons/disk-map16.rgba");
pub const SHORTCUTS16: &[u8; 1024] = include_bytes!("../assets/win95/icons/shortcuts16.rgba");
pub const NOTIFICATIONS16: &[u8; 1024] =
    include_bytes!("../assets/win95/icons/notifications16.rgba");
pub const DEVICE_MANAGER16: &[u8; 1024] =
    include_bytes!("../assets/win95/icons/device-manager16.rgba");
pub const EVENT_VIEWER16: &[u8; 1024] = include_bytes!("../assets/win95/icons/event-viewer16.rgba");
pub const DISK_MANAGEMENT16: &[u8; 1024] =
    include_bytes!("../assets/win95/icons/disk-management16.rgba");
pub const CONFIG_EDITOR16: &[u8; 1024] =
    include_bytes!("../assets/win95/icons/config-editor16.rgba");
pub const MAINTENANCE16: &[u8; 1024] = include_bytes!("../assets/win95/icons/maintenance16.rgba");
pub const FOLDER16: &[u8; 1024] = include_bytes!("../assets/win95/icons/folder16.rgba");
pub const TEXT_FILE16: &[u8; 1024] = include_bytes!("../assets/win95/icons/text-file16.rgba");
pub const IMAGE_FILE16: &[u8; 1024] = include_bytes!("../assets/win95/icons/image-file16.rgba");
pub const DRIVE16: &[u8; 1024] = include_bytes!("../assets/win95/icons/drive16.rgba");

// ---------------------------------------------------------------------------
// 32x32 desktop icons
// ---------------------------------------------------------------------------

pub const TERMINAL32: &[u8; 4096] = include_bytes!("../assets/win95/icons/terminal32.rgba");
pub const FILE_MANAGER32: &[u8; 4096] = include_bytes!("../assets/win95/icons/file-manager32.rgba");
pub const RECYCLE_BIN32: &[u8; 4096] = include_bytes!("../assets/win95/icons/recycle-bin32.rgba");
pub const SETTINGS32: &[u8; 4096] = include_bytes!("../assets/win95/icons/settings32.rgba");
pub const HELP32: &[u8; 4096] = include_bytes!("../assets/win95/icons/help32.rgba");
pub const GENERIC32: &[u8; 4096] = include_bytes!("../assets/win95/icons/generic32.rgba");
pub const NOTEPAD32: &[u8; 4096] = include_bytes!("../assets/win95/icons/notepad32.rgba");
pub const CALCULATOR32: &[u8; 4096] = include_bytes!("../assets/win95/icons/calculator32.rgba");
pub const SEARCH32: &[u8; 4096] = include_bytes!("../assets/win95/icons/search32.rgba");
pub const TASK_MANAGER32: &[u8; 4096] = include_bytes!("../assets/win95/icons/task-manager32.rgba");
pub const IMAGE_VIEWER32: &[u8; 4096] = include_bytes!("../assets/win95/icons/image-viewer32.rgba");
pub const MEDIA_PLAYER32: &[u8; 4096] = include_bytes!("../assets/win95/icons/media-player32.rgba");
pub const DISK_MAP32: &[u8; 4096] = include_bytes!("../assets/win95/icons/disk-map32.rgba");
pub const SHORTCUTS32: &[u8; 4096] = include_bytes!("../assets/win95/icons/shortcuts32.rgba");
pub const NOTIFICATIONS32: &[u8; 4096] =
    include_bytes!("../assets/win95/icons/notifications32.rgba");
pub const DEVICE_MANAGER32: &[u8; 4096] =
    include_bytes!("../assets/win95/icons/device-manager32.rgba");
pub const EVENT_VIEWER32: &[u8; 4096] = include_bytes!("../assets/win95/icons/event-viewer32.rgba");
pub const DISK_MANAGEMENT32: &[u8; 4096] =
    include_bytes!("../assets/win95/icons/disk-management32.rgba");
pub const CONFIG_EDITOR32: &[u8; 4096] =
    include_bytes!("../assets/win95/icons/config-editor32.rgba");
pub const MAINTENANCE32: &[u8; 4096] = include_bytes!("../assets/win95/icons/maintenance32.rgba");
pub const FOLDER32: &[u8; 4096] = include_bytes!("../assets/win95/icons/folder32.rgba");
pub const TEXT_FILE32: &[u8; 4096] = include_bytes!("../assets/win95/icons/text-file32.rgba");
pub const IMAGE_FILE32: &[u8; 4096] = include_bytes!("../assets/win95/icons/image-file32.rgba");
pub const DRIVE32: &[u8; 4096] = include_bytes!("../assets/win95/icons/drive32.rgba");

// ---------------------------------------------------------------------------
// Wallpaper: two-teal 2px checker, 4x4 tile
// ---------------------------------------------------------------------------

pub const CHECKER: Image = Image {
    width: 4,
    height: 4,
    data: include_bytes!("../assets/win95/wallpaper/checker.rgba"),
};

// ---------------------------------------------------------------------------
// Pointer cursors (16x16, 0 transparent / 1 black / 2 white)
// ---------------------------------------------------------------------------

/// Classic arrow, hotspot at the top-left tip.
pub const CURSOR_ARROW: [[u8; 16]; 16] = [
    [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [1, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [1, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [1, 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [1, 2, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [1, 2, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [1, 2, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [1, 2, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0],
    [1, 2, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0],
    [1, 2, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0],
    [1, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0],
    [1, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0],
    [1, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0],
    [1, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0],
    [1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 0],
    [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1],
];

/// Text-insertion beam, hotspot in the middle.
pub const CURSOR_IBEAM: [[u8; 16]; 16] = [
    [0, 0, 0, 0, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0],
];

/// Hourglass "wait" cursor, hotspot in the middle.
pub const CURSOR_WAIT: [[u8; 16]; 16] = [
    [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1],
    [0, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 0],
    [0, 0, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 0, 0],
    [0, 0, 0, 1, 2, 2, 2, 2, 2, 2, 2, 2, 1, 0, 0, 0],
    [0, 0, 0, 0, 1, 2, 2, 2, 2, 2, 2, 1, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 1, 2, 2, 2, 2, 1, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 1, 2, 2, 1, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 1, 2, 2, 1, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 1, 2, 2, 2, 2, 1, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 1, 2, 2, 2, 2, 2, 2, 1, 0, 0, 0, 0],
    [0, 0, 0, 1, 2, 2, 2, 2, 2, 2, 2, 2, 1, 0, 0, 0],
    [0, 0, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 0, 0],
    [0, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 0],
    [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1],
];

/// Pointing hand, hotspot on the index-finger tip.
pub const CURSOR_HAND: [[u8; 16]; 16] = [
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0],
    [0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0],
    [0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0],
    [0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0],
    [0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0],
    [0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0],
    [0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0],
    [0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0],
    [0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0],
    [0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0],
];

// ---------------------------------------------------------------------------
// UI font: DejaVu Sans (regular + bold), 8-bit alpha atlas, ASCII 32..126
// ---------------------------------------------------------------------------

// Generated by `tools/gen_win95_font.py`; see `assets/win95/fonts/README.md`
// and `assets/win95/fonts/LICENSE.txt`. The atlas is a single-channel
// (8-bit alpha) grid of `FONT_CELL_W x FONT_CELL_H` cells, `FONT_COLS` per
// row, glyph `g` (char 32+g) in cell `(g % FONT_COLS, g / FONT_COLS)`. Ink
// is drawn with its pen origin at `(FONT_PEN_X, FONT_PEN_Y)` inside the
// cell; `FONT_ASCENT`/`FONT_DESCENT` give the baseline. The theme crate
// decodes nothing: this is a raw `include_bytes!` plus a const metrics table.

pub const FONT_ATLAS: &[u8] = include_bytes!("../assets/win95/fonts/dejavu_sans_13.bin");
pub const FONT_BOLD_ATLAS: &[u8] = include_bytes!("../assets/win95/fonts/dejavu_sans_13_bold.bin");

/// Per-glyph metrics: proportional `advance`, signed left bearing `lsb`,
/// ink `top` (relative to the line top), and ink `w`/`h`.
#[derive(Clone, Copy, Debug)]
pub struct FontGlyph {
    pub advance: u8,
    pub lsb: i8,
    pub top: u8,
    pub w: u8,
    pub h: u8,
}

pub const FONT_ATLAS_W: u32 = 361;
pub const FONT_ATLAS_H: u32 = 105;
pub const FONT_CELL_W: u32 = 19;
pub const FONT_CELL_H: u32 = 21;
pub const FONT_COLS: u32 = 19;
pub const FONT_ROWS: u32 = 5;
pub const FONT_PEN_X: i32 = 2;
pub const FONT_PEN_Y: i32 = 2;
pub const FONT_ASCENT: u32 = 13;
pub const FONT_DESCENT: u32 = 4;

pub const FONT_GLYPHS: [FontGlyph; 95] = [
    FontGlyph {
        advance: 4,
        lsb: 0,
        top: 0,
        w: 0,
        h: 0,
    },
    FontGlyph {
        advance: 5,
        lsb: 0,
        top: 4,
        w: 5,
        h: 9,
    },
    FontGlyph {
        advance: 6,
        lsb: 0,
        top: 4,
        w: 6,
        h: 9,
    },
    FontGlyph {
        advance: 11,
        lsb: 0,
        top: 3,
        w: 11,
        h: 10,
    },
    FontGlyph {
        advance: 8,
        lsb: 0,
        top: 4,
        w: 8,
        h: 11,
    },
    FontGlyph {
        advance: 12,
        lsb: 0,
        top: 4,
        w: 12,
        h: 9,
    },
    FontGlyph {
        advance: 10,
        lsb: 0,
        top: 4,
        w: 10,
        h: 9,
    },
    FontGlyph {
        advance: 4,
        lsb: 0,
        top: 4,
        w: 4,
        h: 9,
    },
    FontGlyph {
        advance: 5,
        lsb: 0,
        top: 2,
        w: 5,
        h: 12,
    },
    FontGlyph {
        advance: 5,
        lsb: 0,
        top: 2,
        w: 5,
        h: 12,
    },
    FontGlyph {
        advance: 7,
        lsb: 0,
        top: 4,
        w: 7,
        h: 9,
    },
    FontGlyph {
        advance: 11,
        lsb: 0,
        top: 4,
        w: 11,
        h: 9,
    },
    FontGlyph {
        advance: 4,
        lsb: 0,
        top: 11,
        w: 4,
        h: 3,
    },
    FontGlyph {
        advance: 5,
        lsb: 0,
        top: 9,
        w: 5,
        h: 4,
    },
    FontGlyph {
        advance: 4,
        lsb: 0,
        top: 11,
        w: 4,
        h: 2,
    },
    FontGlyph {
        advance: 4,
        lsb: 0,
        top: 4,
        w: 5,
        h: 11,
    },
    FontGlyph {
        advance: 8,
        lsb: 0,
        top: 4,
        w: 8,
        h: 9,
    },
    FontGlyph {
        advance: 8,
        lsb: 0,
        top: 4,
        w: 8,
        h: 9,
    },
    FontGlyph {
        advance: 8,
        lsb: 0,
        top: 4,
        w: 8,
        h: 9,
    },
    FontGlyph {
        advance: 8,
        lsb: 0,
        top: 4,
        w: 8,
        h: 9,
    },
    FontGlyph {
        advance: 8,
        lsb: 0,
        top: 4,
        w: 8,
        h: 9,
    },
    FontGlyph {
        advance: 8,
        lsb: 0,
        top: 4,
        w: 8,
        h: 9,
    },
    FontGlyph {
        advance: 8,
        lsb: 0,
        top: 4,
        w: 8,
        h: 9,
    },
    FontGlyph {
        advance: 8,
        lsb: 0,
        top: 4,
        w: 8,
        h: 9,
    },
    FontGlyph {
        advance: 8,
        lsb: 0,
        top: 4,
        w: 8,
        h: 9,
    },
    FontGlyph {
        advance: 8,
        lsb: 0,
        top: 4,
        w: 8,
        h: 9,
    },
    FontGlyph {
        advance: 4,
        lsb: 0,
        top: 6,
        w: 4,
        h: 7,
    },
    FontGlyph {
        advance: 4,
        lsb: 0,
        top: 6,
        w: 4,
        h: 8,
    },
    FontGlyph {
        advance: 11,
        lsb: 0,
        top: 5,
        w: 11,
        h: 8,
    },
    FontGlyph {
        advance: 11,
        lsb: 0,
        top: 7,
        w: 11,
        h: 6,
    },
    FontGlyph {
        advance: 11,
        lsb: 0,
        top: 5,
        w: 11,
        h: 8,
    },
    FontGlyph {
        advance: 7,
        lsb: 0,
        top: 4,
        w: 7,
        h: 9,
    },
    FontGlyph {
        advance: 13,
        lsb: 0,
        top: 4,
        w: 13,
        h: 11,
    },
    FontGlyph {
        advance: 9,
        lsb: 0,
        top: 4,
        w: 9,
        h: 9,
    },
    FontGlyph {
        advance: 9,
        lsb: 0,
        top: 4,
        w: 9,
        h: 9,
    },
    FontGlyph {
        advance: 9,
        lsb: 0,
        top: 4,
        w: 9,
        h: 9,
    },
    FontGlyph {
        advance: 10,
        lsb: 0,
        top: 4,
        w: 10,
        h: 9,
    },
    FontGlyph {
        advance: 8,
        lsb: 0,
        top: 4,
        w: 8,
        h: 9,
    },
    FontGlyph {
        advance: 7,
        lsb: 0,
        top: 4,
        w: 7,
        h: 9,
    },
    FontGlyph {
        advance: 10,
        lsb: 0,
        top: 4,
        w: 10,
        h: 9,
    },
    FontGlyph {
        advance: 10,
        lsb: 0,
        top: 4,
        w: 10,
        h: 9,
    },
    FontGlyph {
        advance: 4,
        lsb: 0,
        top: 4,
        w: 4,
        h: 9,
    },
    FontGlyph {
        advance: 4,
        lsb: -1,
        top: 4,
        w: 5,
        h: 12,
    },
    FontGlyph {
        advance: 9,
        lsb: 0,
        top: 4,
        w: 9,
        h: 9,
    },
    FontGlyph {
        advance: 7,
        lsb: 0,
        top: 4,
        w: 8,
        h: 9,
    },
    FontGlyph {
        advance: 11,
        lsb: 0,
        top: 4,
        w: 11,
        h: 9,
    },
    FontGlyph {
        advance: 10,
        lsb: 0,
        top: 4,
        w: 10,
        h: 9,
    },
    FontGlyph {
        advance: 10,
        lsb: 0,
        top: 4,
        w: 10,
        h: 9,
    },
    FontGlyph {
        advance: 8,
        lsb: 0,
        top: 4,
        w: 8,
        h: 9,
    },
    FontGlyph {
        advance: 10,
        lsb: 0,
        top: 4,
        w: 10,
        h: 11,
    },
    FontGlyph {
        advance: 9,
        lsb: 0,
        top: 4,
        w: 9,
        h: 9,
    },
    FontGlyph {
        advance: 8,
        lsb: 0,
        top: 4,
        w: 8,
        h: 9,
    },
    FontGlyph {
        advance: 8,
        lsb: -1,
        top: 4,
        w: 9,
        h: 9,
    },
    FontGlyph {
        advance: 10,
        lsb: 0,
        top: 4,
        w: 10,
        h: 9,
    },
    FontGlyph {
        advance: 9,
        lsb: 0,
        top: 4,
        w: 9,
        h: 9,
    },
    FontGlyph {
        advance: 13,
        lsb: 0,
        top: 4,
        w: 13,
        h: 9,
    },
    FontGlyph {
        advance: 9,
        lsb: 0,
        top: 4,
        w: 9,
        h: 9,
    },
    FontGlyph {
        advance: 8,
        lsb: -1,
        top: 4,
        w: 9,
        h: 9,
    },
    FontGlyph {
        advance: 9,
        lsb: 0,
        top: 4,
        w: 9,
        h: 9,
    },
    FontGlyph {
        advance: 5,
        lsb: 0,
        top: 3,
        w: 5,
        h: 12,
    },
    FontGlyph {
        advance: 4,
        lsb: 0,
        top: 4,
        w: 5,
        h: 11,
    },
    FontGlyph {
        advance: 5,
        lsb: 0,
        top: 3,
        w: 5,
        h: 12,
    },
    FontGlyph {
        advance: 11,
        lsb: 0,
        top: 4,
        w: 11,
        h: 9,
    },
    FontGlyph {
        advance: 7,
        lsb: -1,
        top: 13,
        w: 8,
        h: 3,
    },
    FontGlyph {
        advance: 7,
        lsb: 0,
        top: 3,
        w: 7,
        h: 10,
    },
    FontGlyph {
        advance: 8,
        lsb: 0,
        top: 6,
        w: 8,
        h: 7,
    },
    FontGlyph {
        advance: 8,
        lsb: 0,
        top: 2,
        w: 8,
        h: 11,
    },
    FontGlyph {
        advance: 7,
        lsb: 0,
        top: 6,
        w: 7,
        h: 7,
    },
    FontGlyph {
        advance: 8,
        lsb: 0,
        top: 2,
        w: 8,
        h: 11,
    },
    FontGlyph {
        advance: 8,
        lsb: 0,
        top: 6,
        w: 8,
        h: 7,
    },
    FontGlyph {
        advance: 5,
        lsb: 0,
        top: 2,
        w: 5,
        h: 11,
    },
    FontGlyph {
        advance: 8,
        lsb: 0,
        top: 6,
        w: 8,
        h: 10,
    },
    FontGlyph {
        advance: 8,
        lsb: 0,
        top: 2,
        w: 8,
        h: 11,
    },
    FontGlyph {
        advance: 4,
        lsb: 0,
        top: 3,
        w: 4,
        h: 10,
    },
    FontGlyph {
        advance: 4,
        lsb: -1,
        top: 3,
        w: 5,
        h: 13,
    },
    FontGlyph {
        advance: 8,
        lsb: 0,
        top: 2,
        w: 8,
        h: 11,
    },
    FontGlyph {
        advance: 4,
        lsb: 0,
        top: 2,
        w: 4,
        h: 11,
    },
    FontGlyph {
        advance: 13,
        lsb: 0,
        top: 6,
        w: 13,
        h: 7,
    },
    FontGlyph {
        advance: 8,
        lsb: 0,
        top: 6,
        w: 8,
        h: 7,
    },
    FontGlyph {
        advance: 8,
        lsb: 0,
        top: 6,
        w: 8,
        h: 7,
    },
    FontGlyph {
        advance: 8,
        lsb: 0,
        top: 6,
        w: 8,
        h: 10,
    },
    FontGlyph {
        advance: 8,
        lsb: 0,
        top: 6,
        w: 8,
        h: 10,
    },
    FontGlyph {
        advance: 5,
        lsb: 0,
        top: 6,
        w: 6,
        h: 7,
    },
    FontGlyph {
        advance: 7,
        lsb: 0,
        top: 6,
        w: 7,
        h: 7,
    },
    FontGlyph {
        advance: 5,
        lsb: 0,
        top: 4,
        w: 5,
        h: 9,
    },
    FontGlyph {
        advance: 8,
        lsb: 0,
        top: 6,
        w: 8,
        h: 7,
    },
    FontGlyph {
        advance: 8,
        lsb: 0,
        top: 6,
        w: 8,
        h: 7,
    },
    FontGlyph {
        advance: 11,
        lsb: 0,
        top: 6,
        w: 11,
        h: 7,
    },
    FontGlyph {
        advance: 8,
        lsb: 0,
        top: 6,
        w: 8,
        h: 7,
    },
    FontGlyph {
        advance: 8,
        lsb: 0,
        top: 6,
        w: 8,
        h: 10,
    },
    FontGlyph {
        advance: 7,
        lsb: 0,
        top: 6,
        w: 7,
        h: 7,
    },
    FontGlyph {
        advance: 8,
        lsb: 0,
        top: 3,
        w: 8,
        h: 12,
    },
    FontGlyph {
        advance: 4,
        lsb: 0,
        top: 3,
        w: 4,
        h: 13,
    },
    FontGlyph {
        advance: 8,
        lsb: 0,
        top: 3,
        w: 8,
        h: 12,
    },
    FontGlyph {
        advance: 11,
        lsb: 0,
        top: 7,
        w: 11,
        h: 6,
    },
];

pub const FONT_BOLD_GLYPHS: [FontGlyph; 95] = [
    FontGlyph {
        advance: 5,
        lsb: 0,
        top: 0,
        w: 0,
        h: 0,
    },
    FontGlyph {
        advance: 6,
        lsb: 0,
        top: 4,
        w: 6,
        h: 9,
    },
    FontGlyph {
        advance: 7,
        lsb: 0,
        top: 4,
        w: 7,
        h: 9,
    },
    FontGlyph {
        advance: 11,
        lsb: 0,
        top: 4,
        w: 11,
        h: 9,
    },
    FontGlyph {
        advance: 9,
        lsb: 0,
        top: 4,
        w: 9,
        h: 11,
    },
    FontGlyph {
        advance: 13,
        lsb: 0,
        top: 4,
        w: 13,
        h: 9,
    },
    FontGlyph {
        advance: 11,
        lsb: 0,
        top: 4,
        w: 11,
        h: 9,
    },
    FontGlyph {
        advance: 4,
        lsb: 0,
        top: 4,
        w: 4,
        h: 9,
    },
    FontGlyph {
        advance: 6,
        lsb: 0,
        top: 3,
        w: 6,
        h: 12,
    },
    FontGlyph {
        advance: 6,
        lsb: 0,
        top: 3,
        w: 6,
        h: 12,
    },
    FontGlyph {
        advance: 7,
        lsb: 0,
        top: 4,
        w: 7,
        h: 9,
    },
    FontGlyph {
        advance: 11,
        lsb: 0,
        top: 5,
        w: 11,
        h: 8,
    },
    FontGlyph {
        advance: 5,
        lsb: 0,
        top: 11,
        w: 5,
        h: 4,
    },
    FontGlyph {
        advance: 5,
        lsb: 0,
        top: 8,
        w: 5,
        h: 5,
    },
    FontGlyph {
        advance: 5,
        lsb: 0,
        top: 11,
        w: 5,
        h: 2,
    },
    FontGlyph {
        advance: 5,
        lsb: 0,
        top: 4,
        w: 5,
        h: 11,
    },
    FontGlyph {
        advance: 9,
        lsb: 0,
        top: 4,
        w: 9,
        h: 9,
    },
    FontGlyph {
        advance: 9,
        lsb: 0,
        top: 4,
        w: 9,
        h: 9,
    },
    FontGlyph {
        advance: 9,
        lsb: 0,
        top: 4,
        w: 9,
        h: 9,
    },
    FontGlyph {
        advance: 9,
        lsb: 0,
        top: 4,
        w: 9,
        h: 9,
    },
    FontGlyph {
        advance: 9,
        lsb: 0,
        top: 4,
        w: 9,
        h: 9,
    },
    FontGlyph {
        advance: 9,
        lsb: 0,
        top: 4,
        w: 9,
        h: 9,
    },
    FontGlyph {
        advance: 9,
        lsb: 0,
        top: 4,
        w: 9,
        h: 9,
    },
    FontGlyph {
        advance: 9,
        lsb: 0,
        top: 4,
        w: 9,
        h: 9,
    },
    FontGlyph {
        advance: 9,
        lsb: 0,
        top: 4,
        w: 9,
        h: 9,
    },
    FontGlyph {
        advance: 9,
        lsb: 0,
        top: 4,
        w: 9,
        h: 9,
    },
    FontGlyph {
        advance: 5,
        lsb: 0,
        top: 6,
        w: 5,
        h: 7,
    },
    FontGlyph {
        advance: 5,
        lsb: 0,
        top: 6,
        w: 5,
        h: 9,
    },
    FontGlyph {
        advance: 11,
        lsb: 0,
        top: 5,
        w: 11,
        h: 8,
    },
    FontGlyph {
        advance: 11,
        lsb: 0,
        top: 6,
        w: 11,
        h: 7,
    },
    FontGlyph {
        advance: 11,
        lsb: 0,
        top: 5,
        w: 11,
        h: 8,
    },
    FontGlyph {
        advance: 8,
        lsb: 0,
        top: 4,
        w: 8,
        h: 9,
    },
    FontGlyph {
        advance: 13,
        lsb: 0,
        top: 4,
        w: 13,
        h: 11,
    },
    FontGlyph {
        advance: 10,
        lsb: 0,
        top: 4,
        w: 10,
        h: 9,
    },
    FontGlyph {
        advance: 10,
        lsb: 0,
        top: 4,
        w: 10,
        h: 9,
    },
    FontGlyph {
        advance: 10,
        lsb: 0,
        top: 4,
        w: 10,
        h: 9,
    },
    FontGlyph {
        advance: 11,
        lsb: 0,
        top: 4,
        w: 11,
        h: 9,
    },
    FontGlyph {
        advance: 9,
        lsb: 0,
        top: 4,
        w: 9,
        h: 9,
    },
    FontGlyph {
        advance: 9,
        lsb: 0,
        top: 4,
        w: 9,
        h: 9,
    },
    FontGlyph {
        advance: 11,
        lsb: 0,
        top: 4,
        w: 11,
        h: 9,
    },
    FontGlyph {
        advance: 11,
        lsb: 0,
        top: 4,
        w: 11,
        h: 9,
    },
    FontGlyph {
        advance: 5,
        lsb: 0,
        top: 4,
        w: 5,
        h: 9,
    },
    FontGlyph {
        advance: 5,
        lsb: -1,
        top: 4,
        w: 6,
        h: 12,
    },
    FontGlyph {
        advance: 10,
        lsb: 0,
        top: 4,
        w: 11,
        h: 9,
    },
    FontGlyph {
        advance: 8,
        lsb: 0,
        top: 4,
        w: 8,
        h: 9,
    },
    FontGlyph {
        advance: 13,
        lsb: 0,
        top: 4,
        w: 13,
        h: 9,
    },
    FontGlyph {
        advance: 11,
        lsb: 0,
        top: 4,
        w: 11,
        h: 9,
    },
    FontGlyph {
        advance: 11,
        lsb: 0,
        top: 4,
        w: 11,
        h: 9,
    },
    FontGlyph {
        advance: 10,
        lsb: 0,
        top: 4,
        w: 10,
        h: 9,
    },
    FontGlyph {
        advance: 11,
        lsb: 0,
        top: 4,
        w: 11,
        h: 11,
    },
    FontGlyph {
        advance: 10,
        lsb: 0,
        top: 4,
        w: 10,
        h: 9,
    },
    FontGlyph {
        advance: 9,
        lsb: 0,
        top: 4,
        w: 9,
        h: 9,
    },
    FontGlyph {
        advance: 9,
        lsb: 0,
        top: 4,
        w: 9,
        h: 9,
    },
    FontGlyph {
        advance: 11,
        lsb: 0,
        top: 4,
        w: 11,
        h: 9,
    },
    FontGlyph {
        advance: 10,
        lsb: 0,
        top: 4,
        w: 10,
        h: 9,
    },
    FontGlyph {
        advance: 14,
        lsb: 0,
        top: 4,
        w: 14,
        h: 9,
    },
    FontGlyph {
        advance: 10,
        lsb: 0,
        top: 4,
        w: 10,
        h: 9,
    },
    FontGlyph {
        advance: 9,
        lsb: -1,
        top: 4,
        w: 11,
        h: 9,
    },
    FontGlyph {
        advance: 9,
        lsb: 0,
        top: 4,
        w: 9,
        h: 9,
    },
    FontGlyph {
        advance: 6,
        lsb: 0,
        top: 3,
        w: 6,
        h: 12,
    },
    FontGlyph {
        advance: 5,
        lsb: 0,
        top: 4,
        w: 5,
        h: 11,
    },
    FontGlyph {
        advance: 6,
        lsb: 0,
        top: 3,
        w: 6,
        h: 12,
    },
    FontGlyph {
        advance: 11,
        lsb: 0,
        top: 4,
        w: 11,
        h: 9,
    },
    FontGlyph {
        advance: 7,
        lsb: 0,
        top: 13,
        w: 7,
        h: 3,
    },
    FontGlyph {
        advance: 7,
        lsb: 0,
        top: 3,
        w: 7,
        h: 10,
    },
    FontGlyph {
        advance: 9,
        lsb: 0,
        top: 6,
        w: 9,
        h: 7,
    },
    FontGlyph {
        advance: 9,
        lsb: 0,
        top: 3,
        w: 9,
        h: 10,
    },
    FontGlyph {
        advance: 8,
        lsb: 0,
        top: 6,
        w: 8,
        h: 7,
    },
    FontGlyph {
        advance: 9,
        lsb: 0,
        top: 3,
        w: 9,
        h: 10,
    },
    FontGlyph {
        advance: 9,
        lsb: 0,
        top: 6,
        w: 9,
        h: 7,
    },
    FontGlyph {
        advance: 6,
        lsb: 0,
        top: 3,
        w: 6,
        h: 10,
    },
    FontGlyph {
        advance: 9,
        lsb: 0,
        top: 6,
        w: 9,
        h: 10,
    },
    FontGlyph {
        advance: 9,
        lsb: 0,
        top: 3,
        w: 9,
        h: 10,
    },
    FontGlyph {
        advance: 4,
        lsb: 0,
        top: 3,
        w: 4,
        h: 10,
    },
    FontGlyph {
        advance: 4,
        lsb: -1,
        top: 3,
        w: 5,
        h: 13,
    },
    FontGlyph {
        advance: 9,
        lsb: 0,
        top: 3,
        w: 9,
        h: 10,
    },
    FontGlyph {
        advance: 4,
        lsb: 0,
        top: 3,
        w: 4,
        h: 10,
    },
    FontGlyph {
        advance: 14,
        lsb: 0,
        top: 6,
        w: 14,
        h: 7,
    },
    FontGlyph {
        advance: 9,
        lsb: 0,
        top: 6,
        w: 9,
        h: 7,
    },
    FontGlyph {
        advance: 9,
        lsb: 0,
        top: 6,
        w: 9,
        h: 7,
    },
    FontGlyph {
        advance: 9,
        lsb: 0,
        top: 6,
        w: 9,
        h: 10,
    },
    FontGlyph {
        advance: 9,
        lsb: 0,
        top: 6,
        w: 9,
        h: 10,
    },
    FontGlyph {
        advance: 6,
        lsb: 0,
        top: 6,
        w: 7,
        h: 7,
    },
    FontGlyph {
        advance: 8,
        lsb: 0,
        top: 6,
        w: 8,
        h: 7,
    },
    FontGlyph {
        advance: 6,
        lsb: 0,
        top: 4,
        w: 6,
        h: 9,
    },
    FontGlyph {
        advance: 9,
        lsb: 0,
        top: 6,
        w: 9,
        h: 7,
    },
    FontGlyph {
        advance: 8,
        lsb: 0,
        top: 6,
        w: 9,
        h: 7,
    },
    FontGlyph {
        advance: 12,
        lsb: 0,
        top: 6,
        w: 12,
        h: 7,
    },
    FontGlyph {
        advance: 8,
        lsb: 0,
        top: 6,
        w: 9,
        h: 7,
    },
    FontGlyph {
        advance: 8,
        lsb: 0,
        top: 6,
        w: 9,
        h: 10,
    },
    FontGlyph {
        advance: 8,
        lsb: 0,
        top: 6,
        w: 8,
        h: 7,
    },
    FontGlyph {
        advance: 9,
        lsb: 0,
        top: 3,
        w: 9,
        h: 12,
    },
    FontGlyph {
        advance: 5,
        lsb: 0,
        top: 3,
        w: 5,
        h: 13,
    },
    FontGlyph {
        advance: 9,
        lsb: 0,
        top: 3,
        w: 9,
        h: 12,
    },
    FontGlyph {
        advance: 11,
        lsb: 0,
        top: 7,
        w: 11,
        h: 6,
    },
];
