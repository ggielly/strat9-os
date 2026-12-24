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

#![cfg_attr(not(test), no_std)]
#![cfg_attr(not(test), no_main)]
#![cfg_attr(not(test), feature(alloc_error_handler))]

extern crate alloc;

#[cfg(not(test))]
use core::{alloc::Layout, panic::PanicInfo};
use strat9_syscall::{call, data::TimeSpec};

mod input;
mod renderer;

use input::InputHandler;
use renderer::Renderer;
use terminal_core::TerminalCore;

const DEFAULT_FG: u32 = 0xE2E8F0;
const DEFAULT_BG: u32 = 0x12161E;

/// Cursor blink period. Blinking is the only periodic redraw source.
const CURSOR_BLINK_MS: u64 = 500;
/// Idle sleep when no input is pending (5 ms).
const IDLE_SLEEP_NS: i64 = 5_000_000;

alloc_freelist::define_freelist_brk_allocator!(
    pub struct BumpAllocator;
    brk = strat9_syscall::call::brk;
    heap_max = 16 * 1024 * 1024;
);

#[cfg(not(test))]
#[global_allocator]
static GLOBAL_ALLOCATOR: BumpAllocator = BumpAllocator;

#[cfg(not(test))]
#[alloc_error_handler]
fn alloc_error(_layout: Layout) -> ! {
    let _ = call::debug_log(b"[console] OOM\n");
    loop {
        let _ = call::sched_yield();
    }
}

#[cfg(not(test))]
#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    call::handle_panic("strate-console", info);
}

#[cfg(not(test))]
#[no_mangle]
pub extern "C" fn _start() -> ! {
    let _ = call::debug_log(b"[console] strate-console starting\n");

    let mut rend = match Renderer::open() {
        Some(r) => r,
        None => {
            let _ = call::debug_log(b"[console] FATAL: cannot open /dev/vasistas/0.0\n");
            loop {
                let _ = call::sched_yield();
            }
        }
    };

    // inputd may start after us: retry the subscription instead of failing.
    let mut kbd = match InputHandler::open() {
        Some(k) => k,
        None => {
            let _ = call::debug_log(b"[console] waiting for inputd (/srv/input)...\n");
            loop {
                let req = TimeSpec {
                    tv_sec: 0,
                    tv_nsec: 20_000_000,
                };
                let mut rem = TimeSpec {
                    tv_sec: 0,
                    tv_nsec: 0,
                };
                let _ = call::nanosleep(&req, &mut rem);
                if let Some(k) = InputHandler::open() {
                    break k;
                }
            }
        }
    };

    let mut term = TerminalCore::new(rend.cols, rend.rows, DEFAULT_FG, DEFAULT_BG);

    let banner = b"\n\
        \x1b[1;36m========================================\x1b[0m\n\
        \x1b[1;36m  strat9-os console (ring 3)\x1b[0m\n\
        \x1b[1;36m========================================\x1b[0m\n\
        \x1b[90mType 'help' for commands.\x1b[0m\n\n";
    term.process_bytes(banner);

    rend.render(
        &term.screen,
        term.cursor_row,
        term.cursor_col,
        term.rows,
        true,
    );

    let mut cursor_visible = true;
    let mut next_blink_ms = now_ms().saturating_add(CURSOR_BLINK_MS);
    let mut input = [0u8; 64];

    loop {
        let mut dirty = false;

        // Drain the input client; text bytes are already decoded UTF-8.
        let text_n = kbd.read_text(&mut input);
        if text_n > 0 && term.process_bytes(&input[..text_n]) {
            dirty = true;
        }

        // Cursor blink is the only periodic redraw source.
        let now = now_ms();
        if now >= next_blink_ms && next_blink_ms != u64::MAX {
            cursor_visible = !cursor_visible;
            let steps = (now - next_blink_ms) / CURSOR_BLINK_MS + 1;
            next_blink_ms = next_blink_ms
                .saturating_add(steps.saturating_mul(CURSOR_BLINK_MS));
            dirty = true;
        }

        if dirty {
            rend.render(
                &term.screen,
                term.cursor_row,
                term.cursor_col,
                term.rows,
                cursor_visible,
            );
            let _ = call::sched_yield();
        } else {
            // input-client poll is non-blocking, so sleep briefly when idle
            // instead of spinning; rendering stays damage-driven.
            let req = TimeSpec {
                tv_sec: 0,
                tv_nsec: IDLE_SLEEP_NS,
            };
            let mut rem = TimeSpec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            let _ = call::nanosleep(&req, &mut rem);
        }
    }
}

/// Monotonic time in milliseconds, used for cursor blinking only.
fn now_ms() -> u64 {
    let mut ts = TimeSpec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    if call::clock_gettime(strat9_syscall::CLOCK_MONOTONIC, &mut ts).is_ok() {
        (ts.tv_sec.max(0) as u64)
            .saturating_mul(1000)
            .saturating_add((ts.tv_nsec.max(0) as u64) / 1_000_000)
    } else {
        0
    }
}
