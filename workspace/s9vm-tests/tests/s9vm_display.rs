//! L2: s9vm display model and display ABI (phase 1 text console).
//!
//! The pure model is compiled verbatim via `#[path]`; it only depends on
//! `core`/`alloc` and `strat9_abi`.

extern crate alloc;

#[path = "../../kernel/src/s9vm/display.rs"]
mod display;

use alloc::vec;
use core::mem::{align_of, size_of};
use display::{copy_cells_bytes, DisplayModel};
use strat9_abi::vmm::{
    VmmDisplayInfo, VmmDisplayInputEvent, VmmDisplayReadRequest, VmmDisplayRect,
    VMM_DISPLAY_ABI_VERSION, VMM_DISPLAY_FLAG_CURSOR, VMM_DISPLAY_FLAG_FULL,
    VMM_DISPLAY_FORMAT_TEXT_CELLS, VMM_DISPLAY_INPUT_KEY, VMM_DISPLAY_INPUT_POINTER,
    VMM_DISPLAY_INPUT_RELEASE_ALL, VMM_DISPLAY_MAX_RECTS, VMM_DISPLAY_MODE_OFF,
    VMM_DISPLAY_MODE_TEXT,
};

const BLANK: u16 = 0x0720;

fn blank_screen() -> alloc::vec::Vec<u16> {
    vec![BLANK; 80 * 25]
}

fn full_rect() -> VmmDisplayRect {
    VmmDisplayRect {
        x: 0,
        y: 0,
        width: 80,
        height: 25,
    }
}

#[test]
fn display_abi_layout_and_constants() {
    assert_eq!(VMM_DISPLAY_ABI_VERSION, 1);
    assert_eq!(size_of::<VmmDisplayRect>(), 16);
    assert_eq!(align_of::<VmmDisplayRect>(), 4);
    assert_eq!(size_of::<VmmDisplayReadRequest>(), 32);
    assert_eq!(align_of::<VmmDisplayReadRequest>(), 4);
    assert_eq!(size_of::<VmmDisplayInfo>(), 300);
    assert_eq!(align_of::<VmmDisplayInfo>(), 4);
    assert_eq!(size_of::<VmmDisplayInputEvent>(), 16);
    assert_eq!(align_of::<VmmDisplayInputEvent>(), 4);
    assert_eq!(VMM_DISPLAY_MAX_RECTS, 16);
    assert_eq!(VMM_DISPLAY_MODE_OFF, 0);
    assert_eq!(VMM_DISPLAY_MODE_TEXT, 1);
    assert_eq!(VMM_DISPLAY_FORMAT_TEXT_CELLS, 0);
    assert_eq!(VMM_DISPLAY_INPUT_KEY, 0);
    assert_eq!(VMM_DISPLAY_INPUT_POINTER, 1);
    assert_eq!(VMM_DISPLAY_INPUT_RELEASE_ALL, 2);
}

#[test]
fn first_sync_reports_full_and_drains_once() {
    let mut model = DisplayModel::new_text(80, 25);
    let sync = model.sync_text(&blank_screen(), 3, 4, true);
    assert!(sync.changed);
    assert!(sync.full);
    assert_eq!(sync.seq, 1);
    assert_eq!(sync.rects, vec![full_rect()]);

    let info = model.info();
    assert_eq!(info.abi_version, VMM_DISPLAY_ABI_VERSION);
    assert_eq!(info.mode, VMM_DISPLAY_MODE_TEXT);
    assert_eq!(info.format, VMM_DISPLAY_FORMAT_TEXT_CELLS);
    assert_eq!(info.width, 80);
    assert_eq!(info.height, 25);
    assert_eq!(info.stride, 160);
    assert_eq!(info.cursor_x, 3);
    assert_eq!(info.cursor_y, 4);
    assert_eq!(info.rect_count, 1);
    assert_eq!(info.rects[0], full_rect());
    assert_eq!(info.flags & VMM_DISPLAY_FLAG_FULL, VMM_DISPLAY_FLAG_FULL);
    assert_eq!(info.flags & VMM_DISPLAY_FLAG_CURSOR, VMM_DISPLAY_FLAG_CURSOR);

    assert_eq!(model.take_update(), vec![full_rect()]);
    let after = model.info();
    assert_eq!(after.rect_count, 0);
    assert_eq!(after.flags & VMM_DISPLAY_FLAG_FULL, 0);
}

#[test]
fn unchanged_screen_keeps_seq() {
    let mut model = DisplayModel::new_text(80, 25);
    model.sync_text(&blank_screen(), 0, 0, false);
    model.take_update();
    let sync = model.sync_text(&blank_screen(), 0, 0, false);
    assert!(!sync.changed);
    assert!(!sync.full);
    assert_eq!(sync.seq, 1);
    assert!(sync.rects.is_empty());
    assert_eq!(model.info().seq, 1);
}

#[test]
fn changed_cells_produce_bounded_dirty_rects() {
    let mut model = DisplayModel::new_text(80, 25);
    model.sync_text(&blank_screen(), 0, 0, false);
    model.take_update();

    let mut cells = blank_screen();
    cells[2] = 0x0741;
    cells[3] = 0x0742;
    let sync = model.sync_text(&cells, 0, 0, false);
    assert!(sync.changed);
    assert!(!sync.full);
    assert_eq!(sync.seq, 2);
    assert_eq!(
        sync.rects,
        vec![VmmDisplayRect {
            x: 2,
            y: 0,
            width: 2,
            height: 1,
        }]
    );
    assert_eq!(model.take_update(), sync.rects);
}

#[test]
fn identical_runs_on_adjacent_rows_merge_vertically() {
    let mut model = DisplayModel::new_text(80, 25);
    model.sync_text(&blank_screen(), 0, 0, false);
    model.take_update();

    let mut cells = blank_screen();
    cells[80 + 10] = 0x0758;
    cells[160 + 10] = 0x0759;
    let sync = model.sync_text(&cells, 0, 0, false);
    assert_eq!(
        sync.rects,
        vec![VmmDisplayRect {
            x: 10,
            y: 1,
            width: 1,
            height: 2,
        }]
    );
}

#[test]
fn cursor_change_bumps_seq_and_marks_cursor_cells() {
    let mut model = DisplayModel::new_text(80, 25);
    model.sync_text(&blank_screen(), 0, 0, true);
    model.take_update();

    let sync = model.sync_text(&blank_screen(), 5, 3, true);
    assert!(sync.changed);
    assert!(!sync.full);
    assert_eq!(sync.seq, 2);
    assert_eq!(
        sync.rects,
        vec![
            VmmDisplayRect {
                x: 0,
                y: 0,
                width: 1,
                height: 1,
            },
            VmmDisplayRect {
                x: 5,
                y: 3,
                width: 1,
                height: 1,
            },
        ]
    );
    let info = model.info();
    assert_eq!(info.cursor_x, 5);
    assert_eq!(info.cursor_y, 3);
    assert_eq!(info.flags & VMM_DISPLAY_FLAG_CURSOR, VMM_DISPLAY_FLAG_CURSOR);
}

#[test]
fn too_many_dirty_runs_degrade_to_full_screen() {
    let mut model = DisplayModel::new_text(80, 25);
    model.sync_text(&blank_screen(), 0, 0, false);
    model.take_update();

    let mut cells = blank_screen();
    for x in (0..80).step_by(2) {
        cells[x] = 0x0758;
    }
    let sync = model.sync_text(&cells, 0, 0, false);
    assert!(sync.changed);
    assert!(sync.full);
    assert_eq!(sync.rects, vec![full_rect()]);
    let info = model.info();
    assert_eq!(info.rect_count, 1);
    assert_eq!(info.rects[0], full_rect());
    assert_eq!(info.flags & VMM_DISPLAY_FLAG_FULL, VMM_DISPLAY_FLAG_FULL);
}

#[test]
fn read_cells_is_bounded_and_row_major() {
    let mut model = DisplayModel::new_text(80, 25);
    assert!(model.read_cells(0, 0, 1, 1).is_none());

    let mut cells = blank_screen();
    cells[0] = 0x1111;
    cells[1] = 0x2222;
    cells[80] = 0x3333;
    cells[81] = 0x4444;
    model.sync_text(&cells, 0, 0, false);

    assert_eq!(
        model.read_cells(0, 0, 2, 2),
        Some(vec![0x1111, 0x2222, 0x3333, 0x4444])
    );
    assert_eq!(model.read_cells(79, 24, 1, 1), Some(vec![BLANK]));
    assert!(model.read_cells(80, 0, 1, 1).is_none());
    assert!(model.read_cells(79, 0, 2, 1).is_none());
    assert!(model.read_cells(0, 24, 1, 2).is_none());
    assert!(model.read_cells(0, 0, 0, 1).is_none());
    assert!(model.read_cells(0, 0, 1, 0).is_none());
    assert!(model.read_cells(u32::MAX, 0, 2, 1).is_none());
}

#[test]
fn cell_bytes_support_mid_cell_offsets() {
    let cells = [0x1234u16, 0xABCD];
    let mut out = [0u8; 8];
    assert_eq!(copy_cells_bytes(&cells, 0, &mut out), Some(4));
    assert_eq!(&out[..4], &[0x34, 0x12, 0xCD, 0xAB]);
    assert_eq!(copy_cells_bytes(&cells, 1, &mut out), Some(3));
    assert_eq!(&out[..3], &[0x12, 0xCD, 0xAB]);
    assert_eq!(copy_cells_bytes(&cells, 4, &mut out), None);
}

#[test]
fn unavailable_framebuffer_is_off_until_next_sync() {
    let mut model = DisplayModel::new_text(80, 25);
    model.sync_text(&blank_screen(), 0, 0, true);
    let before = model.seq();
    model.set_off();
    let info = model.info();
    assert_eq!(info.mode, VMM_DISPLAY_MODE_OFF);
    assert_eq!(info.rect_count, 0);
    assert_eq!(info.stride, 0);
    assert_eq!(info.flags, 0);
    assert!(model.seq() > before);

    let sync = model.sync_text(&blank_screen(), 0, 0, false);
    assert!(sync.full);
    assert!(sync.changed);
    assert_eq!(model.info().mode, VMM_DISPLAY_MODE_TEXT);
}
