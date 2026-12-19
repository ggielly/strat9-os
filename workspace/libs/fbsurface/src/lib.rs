// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2023-26 Guillaume Gielly
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Contiguous framebuffer surfaces for strat9.
//!
//! This crate is the single internal API for pixel buffers: one geometry
//! type, one pixel format, one damage model, one clipping rule. It has no OS
//! dependency (and no allocator unless you use [`OwnedSurface`]), so it
//! builds for the kernel *and* runs its tests on the host:
//!
//! ```text
//! cargo test -p fbsurface
//! ```
//!
//! # Layers
//!
//! | Type | Role |
//! |---|---|
//! | [`Dims`], [`Rect`], [`RectSet`] | geometry and damage, no pixel knowledge |
//! | [`Format`], [`Packed`], [`Rgb`] | native layout and one explicit conversion point |
//! | [`PixelOps`], [`ScalarOps`] | raw 32-bit primitives, monomorphised |
//! | [`Canvas`] | validated surface: fill, blit, blend, convert, damage |
//! | [`View`], [`Source`] | read-only surface and the sealed copy source |
//! | [`OwnedSurface`] | heap 32 bpp back buffer with persistent damage |
//!
//! `Canvas` borrows caller memory or points at MMIO; `OwnedSurface` owns a
//! `Vec<u32>` and builds a temporary `Canvas` for each drawing call, which
//! keeps the borrow checker in charge of the storage lifetime.
//!
//! The kernel adapter lives in `strat9-kernel`'s `framebuffer::surface`:
//! it implements [`PixelOps`] over the existing SSE2 backend and returns an
//! FPU guard from every drawing call. Nothing in this crate knows about
//! interrupts, locks or physical memory.
//!
//! # What is deliberately absent
//!
//! No text, fonts, widgets, Z-order, windows or presentation policy. No
//! trait objects: the storage is a pointer plus a pitch, and the backend is
//! a type parameter. No implicit allocation (except [`OwnedSurface`]) and no
//! implicit format conversion: [`Canvas::blit`] refuses mismatched layouts,
//! and [`Canvas::convert_from`] is the one place that re-encodes pixels.

#![cfg_attr(not(test), no_std)]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

pub mod canvas;
pub mod format;
pub mod geom;
pub mod ops;
pub mod owned;
pub mod view;

pub use canvas::{Canvas, Error};
pub use format::{Format, Packed, Rgb};
pub use geom::{Dims, Rect, RectSet, DEFAULT_SET_CAPACITY};
pub use ops::{blend_word, NoGuard, PixelGuard, PixelOps, ScalarOps};
pub use owned::OwnedSurface;
pub use view::{Source, View};

/// Maximum number of damage rectangles tracked by default.
pub const MAX_RECTS: usize = DEFAULT_SET_CAPACITY;
