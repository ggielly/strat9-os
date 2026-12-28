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

//! Pure, testable pieces of the Lucarne window manager.
//!
//! The desktop itself needs the freestanding binary runtime, but its geometry
//! (`Damage` accumulation, rect intersection/union, point tests) is plain
//! arithmetic. Keeping it in this `no_std` library lets `cargo test -p lucarne`
//! exercise it on the host without linking the `no_main` image.

#![no_std]

extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod calc;
pub mod columns;
pub mod editor;
pub mod geom;
pub mod image;
pub mod modes;
pub mod path;
pub mod procfs;
pub mod resize;
pub mod selection;
pub mod shell;
pub mod time;
pub mod treemap;
pub mod vfs;
