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

//! Slab sub-allocator for `no_std` kernels.
//!
//! Small allocations are rounded up to a size class, carved from whole pages
//! obtained through a caller-supplied [`PageSource`]. Freed blocks return to a
//! per-page free list; pages move between the partial list and the "full"
//! state, and are returned to the source once fully empty.
//!
//! The optional `poison` feature fills freed blocks with [`POISON_BYTE`] and
//! stamps a tail canary, verifying both on reuse to catch use-after-free and
//! overflow. Findings are reported through the [`Diagnostics`] trait so the
//! allocator itself never depends on a console or logging crate.

#![cfg_attr(not(test), no_std)]
#![deny(unsafe_op_in_unsafe_fn)]

use core::{
    alloc::Layout,
    ptr,
    sync::atomic::{AtomicUsize, Ordering},
};

/// Size of one slab page.
pub const PAGE_SIZE: usize = 4096;

/// Byte pattern written to the body of freed slab blocks.
pub const POISON_BYTE: u8 = 0xDE;
/// Canary word placed at the last 4 bytes of each slab block while allocated.
pub const SLAB_CANARY: u32 = 0xDEAD_BEEF;
/// Canary state written when a block is on the free list (poison feature).
///
/// Reusing a block transitions it back to [`SLAB_CANARY`]; freeing a block that
/// already carries this value is a double free and is rejected.
const SLAB_FREED_CANARY: u32 = 0;
/// Bytes reserved at the end of every slab block for the canary + padding.
/// The user-visible allocation size is `slab_size - REDZONE_TAIL`, ensuring
/// writes to the full user area cannot overwrite the canary.
const REDZONE_TAIL: usize = 8;

/// Slab block sizes chosen to bound internal fragmentation to ~25% worst-case
/// (average ~12%) instead of 50% with pure power-of-two classes.
const SLAB_SIZES: [usize; 26] = [
    8, 16, 24, 32, 48, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384, 448, 512, 640, 768, 896,
    1024, 1280, 1536, 1792, 2048,
];
const NUM_SLABS: usize = SLAB_SIZES.len();

/// Maximum payload size that can be served from the slab allocator.
///
/// Must account for [`REDZONE_TAIL`]: the chosen slab class must be at least
/// `payload + redzone` bytes.
pub const MAX_SLAB_SIZE: usize = SLAB_SIZES[NUM_SLABS - 1] - REDZONE_TAIL;

/// Largest power-of-two divisor of `s`: the alignment guaranteed for every
/// block of a class whose block size is `s`.
#[inline]
const fn alignment_of(s: usize) -> usize {
    1usize << s.trailing_zeros()
}

/// Source of whole, zeroed, 4 KiB-aligned pages.
///
/// # Safety
///
/// `alloc_page` must return a 4 KiB-aligned page that is zeroed and writable
/// through a stable identity/direct mapping. The slab writes a [`SlabPageHeader`]
/// at offset 0 and carves blocks in place, so pointer arithmetic must stay
/// valid for the whole page lifetime. `free_page` must only be called with a
/// page previously returned by `alloc_page`.
pub unsafe trait PageSource {
    /// Context threaded from the caller (e.g. an IRQ-disabled token).
    type Ctx;

    /// Allocate one zeroed, 4 KiB-aligned, writable page.
    ///
    /// # Safety
    /// Caller must hold whatever lock/context the source requires.
    unsafe fn alloc_page(&self, ctx: &Self::Ctx) -> Option<ptr::NonNull<u8>>;

    /// Return a page to the source.
    ///
    /// # Safety
    /// `page` must have come from `alloc_page` of the same source and must not
    /// be referenced afterwards.
    unsafe fn free_page(&self, page: ptr::NonNull<u8>, ctx: &Self::Ctx);
}

/// Reported when a freed block's poison body was overwritten before reuse.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UseAfterFree {
    pub slab_size: usize,
    pub block: usize,
    pub offset: usize,
    pub bytes: [u8; 4],
}

/// Reported when a block's tail canary was overwritten before reuse.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CanaryOverflow {
    pub slab_size: usize,
    pub block: usize,
    pub expected: u32,
    pub got: u32,
}

/// Sink for corruption findings.
///
/// All methods have no-op defaults so `()` can be used when detection is off.
pub trait Diagnostics {
    fn use_after_free(&self, ev: UseAfterFree) {
        let _ = ev;
    }
    fn canary_overflow(&self, ev: CanaryOverflow) {
        let _ = ev;
    }
}

impl Diagnostics for () {}

/// Allocator counters. `pages_live == pages_allocated - pages_reclaimed`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Stats {
    pub pages_allocated: usize,
    pub pages_reclaimed: usize,
    pub pages_live: usize,
}

/// Header at the base of each 4 KiB page dedicated to a slab class.
///
/// Page layout:
/// ```text
/// [0 .. SLAB_HEADER_SIZE)   SlabPageHeader  (24 bytes)
/// [blocks_offset .. 4096)   slab blocks, each SLAB_SIZES[ci] bytes
/// ```
#[repr(C)]
struct SlabPageHeader {
    /// Next page in the partial list for this class (null = end of list).
    next_partial: *mut SlabPageHeader,
    /// Head of the intra-page free-block chain (null = page is full).
    free_head: *mut u8,
    /// Free blocks currently in this page.
    free_count: u32,
    /// Total blocks this page can hold (constant per class after refill).
    total_blocks: u32,
}

// SAFETY: only accessed under the allocator's external lock.
unsafe impl Send for SlabPageHeader {}
unsafe impl Sync for SlabPageHeader {}

/// Byte offset at which slab blocks begin within each slab page.
const SLAB_HEADER_SIZE: usize = core::mem::size_of::<SlabPageHeader>();

// Compile-time invariants.
const _: () = assert!(
    SLAB_HEADER_SIZE == 24,
    "SlabPageHeader size changed : update docs"
);
const _: () = assert!(
    (PAGE_SIZE - SLAB_HEADER_SIZE) / SLAB_SIZES[NUM_SLABS - 1] >= 1,
    "SlabPageHeader too large: largest slab class gets 0 blocks per page"
);

/// Slab allocator over a [`PageSource`].
pub struct SlabAllocator<P: PageSource, D: Diagnostics = ()> {
    partial_pages: [*mut SlabPageHeader; NUM_SLABS],
    source: P,
    diag: D,
    pages_allocated: AtomicUsize,
    pages_reclaimed: AtomicUsize,
}

// SAFETY: every raw pointer is only dereferenced while `&mut self` is held by
// the caller's lock. `P`/`D` are threaded through without further guarantees.
unsafe impl<P: PageSource + Send, D: Diagnostics + Send> Send for SlabAllocator<P, D> {}
unsafe impl<P: PageSource + Send, D: Diagnostics + Send> Sync for SlabAllocator<P, D> {}

impl<P: PageSource, D: Diagnostics> SlabAllocator<P, D> {
    /// Create an empty allocator.
    pub const fn new(source: P, diag: D) -> Self {
        SlabAllocator {
            partial_pages: [ptr::null_mut(); NUM_SLABS],
            source,
            diag,
            pages_allocated: AtomicUsize::new(0),
            pages_reclaimed: AtomicUsize::new(0),
        }
    }

    /// All size classes, ascending.
    pub const fn sizes() -> &'static [usize] {
        &SLAB_SIZES
    }

    /// Return the slab class index for `layout`, or `None` if unservable.
    ///
    /// The chosen class must be large enough for the payload plus the redzone
    /// tail and guarantee the requested alignment for every block it carves.
    #[inline]
    pub fn class_index_for_layout(layout: Layout) -> Option<usize> {
        for (i, &s) in SLAB_SIZES.iter().enumerate() {
            if layout.size() + REDZONE_TAIL <= s && layout.align() <= alignment_of(s) {
                return Some(i);
            }
        }
        None
    }

    /// Block size in bytes for class `ci`.
    #[inline]
    pub fn class_size(ci: usize) -> usize {
        SLAB_SIZES[ci]
    }

    /// Guaranteed alignment in bytes for class `ci`.
    #[inline]
    pub fn class_alignment(ci: usize) -> usize {
        alignment_of(SLAB_SIZES[ci])
    }

    /// Number of blocks that fit in one page for class `ci`.
    #[inline]
    pub fn blocks_per_page(ci: usize) -> usize {
        let align = alignment_of(SLAB_SIZES[ci]);
        let blocks_offset = (SLAB_HEADER_SIZE + align - 1) & !(align - 1);
        (PAGE_SIZE - blocks_offset) / SLAB_SIZES[ci]
    }

    /// Allocate one block large enough for `layout`.
    ///
    /// # Safety
    /// Caller must hold the lock protecting this allocator and pass a `ctx`
    /// valid for `P`.
    pub unsafe fn alloc(&mut self, layout: Layout, ctx: &P::Ctx) -> Option<ptr::NonNull<u8>> {
        let ci = Self::class_index_for_layout(layout)?;
        unsafe { self.alloc_block(ci, ctx) }
    }

    /// Return `ptr` (allocated with `layout`) to its slab page.
    ///
    /// # Safety
    /// `ptr` must have come from [`alloc`](Self::alloc) with the same `layout`,
    /// and the caller must hold the protecting lock.
    pub unsafe fn dealloc(&mut self, ptr: ptr::NonNull<u8>, layout: Layout, ctx: &P::Ctx) {
        let ci = Self::class_index_for_layout(layout)
            .expect("class_index_for_layout called for unsupported slab layout");
        unsafe { self.dealloc_block(ptr.as_ptr(), ci, ctx) };
    }

    /// Snapshot of the allocator counters.
    pub fn stats(&self) -> Stats {
        let pages_allocated = self.pages_allocated.load(Ordering::Relaxed);
        let pages_reclaimed = self.pages_reclaimed.load(Ordering::Relaxed);
        Stats {
            pages_allocated,
            pages_reclaimed,
            pages_live: pages_allocated.saturating_sub(pages_reclaimed),
        }
    }

    /// Whether `page_base` is currently linked in class `ci`'s partial list.
    ///
    /// Always `Some`: returns `Some(false)` when the page is absent from the
    /// list (full or already reclaimed). Takes `&self`, so the caller is
    /// responsible for holding the lock.
    pub fn page_in_partial_list(&self, ci: usize, page_base: usize) -> Option<bool> {
        let mut cur = self.partial_pages[ci];
        while !cur.is_null() {
            if cur as usize == page_base {
                return Some(true);
            }
            // SAFETY: list nodes are only linked under the caller's lock.
            cur = unsafe { (*cur).next_partial };
        }
        Some(false)
    }

    /// `(page_count, free_blocks)` for class `ci`'s partial list.
    ///
    /// Intended for diagnostics; takes `&self`, so the caller holds the lock.
    pub fn partial_stats(&self, ci: usize) -> (usize, u32) {
        let mut head = self.partial_pages[ci];
        let mut page_count = 0usize;
        let mut free_blocks = 0u32;
        while !head.is_null() {
            page_count += 1;
            // SAFETY: list nodes are only linked under the caller's lock.
            free_blocks = free_blocks.saturating_add(unsafe { (*head).free_count });
            head = unsafe { (*head).next_partial };
        }
        (page_count, free_blocks)
    }

    /// Allocate one page, write its header, carve the blocks and prepend it to
    /// `partial_pages[ci]`.
    // SAFETY: caller holds the lock; the page is fully writable.
    unsafe fn refill(&mut self, ci: usize, ctx: &P::Ctx) {
        let slab_size = SLAB_SIZES[ci];
        let slab_align = alignment_of(slab_size);
        let blocks_offset = (SLAB_HEADER_SIZE + slab_align - 1) & !(slab_align - 1);
        let num_blocks = (PAGE_SIZE - blocks_offset) / slab_size;
        debug_assert!(
            num_blocks >= 1,
            "refill: slab_size {} yields 0 blocks",
            slab_size
        );

        let page = match unsafe { self.source.alloc_page(ctx) } {
            Some(page) => page,
            None => return, // OOM: alloc_block sees a null partial and returns None
        };
        self.pages_allocated.fetch_add(1, Ordering::Relaxed);

        let page_virt = page.as_ptr();

        // Initialise page header at byte 0.
        let header = page_virt as *mut SlabPageHeader;
        unsafe {
            (*header).next_partial = ptr::null_mut();
            (*header).free_head = ptr::null_mut();
            (*header).free_count = 0;
            (*header).total_blocks = num_blocks as u32;
        }

        // Carve blocks starting at an alignment-respecting offset, highest index
        // first so the lowest-address block ends up at the head (cosmetic).
        let blocks_start = unsafe { page_virt.add(blocks_offset) };
        for i in (0..num_blocks).rev() {
            let block = unsafe { blocks_start.add(i * slab_size) };
            debug_assert_eq!(
                (block as usize) & (slab_align - 1),
                0,
                "slab block alignment invariant broken for class {}",
                slab_size
            );
            unsafe {
                *(block as *mut *mut u8) = (*header).free_head;
            }
            if cfg!(feature = "poison") {
                let end = slab_size.saturating_sub(4);
                for off in 8..end {
                    unsafe { *block.add(off) = POISON_BYTE };
                }
                if slab_size >= 12 {
                    let cp = unsafe { block.add(slab_size - 4) as *mut u32 };
                    unsafe { *cp = SLAB_FREED_CANARY };
                }
            }
            unsafe {
                (*header).free_head = block;
                (*header).free_count += 1;
            }
        }

        // Prepend to partial list.
        unsafe {
            (*header).next_partial = self.partial_pages[ci];
        }
        self.partial_pages[ci] = header;
    }

    /// Pop one block from the first partial page for class `ci`.
    // SAFETY: caller holds the lock.
    unsafe fn alloc_block(&mut self, ci: usize, ctx: &P::Ctx) -> Option<ptr::NonNull<u8>> {
        if self.partial_pages[ci].is_null() {
            unsafe { self.refill(ci, ctx) };
        }
        let header = self.partial_pages[ci];
        if header.is_null() {
            return None;
        }

        let block = unsafe { (*header).free_head };
        if block.is_null() {
            debug_assert!(false, "alloc_block: partial page has null free_head");
            return None;
        }

        unsafe {
            (*header).free_head = *(block as *const *mut u8);
            (*header).free_count -= 1;
        }

        // Remove page from partial list when it is now full (free_count == 0).
        if unsafe { (*header).free_count } == 0 {
            self.partial_pages[ci] = unsafe { (*header).next_partial };
            unsafe { (*header).next_partial = ptr::null_mut() };
        }

        if cfg!(feature = "poison") {
            let slab_size = SLAB_SIZES[ci];
            let end = slab_size.saturating_sub(4);
            let mut bad_off: Option<usize> = None;
            for off in 8..end {
                if unsafe { *block.add(off) } != POISON_BYTE {
                    bad_off = Some(off);
                    break;
                }
            }
            if let Some(off) = bad_off {
                let b0 = unsafe { *block.add(off) };
                let b1 = if off + 1 < slab_size {
                    unsafe { *block.add(off + 1) }
                } else {
                    0
                };
                let b2 = if off + 2 < slab_size {
                    unsafe { *block.add(off + 2) }
                } else {
                    0
                };
                let b3 = if off + 3 < slab_size {
                    unsafe { *block.add(off + 3) }
                } else {
                    0
                };
                self.diag.use_after_free(UseAfterFree {
                    slab_size,
                    block: block as usize,
                    offset: off,
                    bytes: [b0, b1, b2, b3],
                });
            }
            if slab_size >= 12 {
                let cp = unsafe { block.add(slab_size - 4) as *mut u32 };
                let canary = unsafe { *cp };
                if canary != SLAB_FREED_CANARY {
                    self.diag.canary_overflow(CanaryOverflow {
                        slab_size,
                        block: block as usize,
                        expected: SLAB_CANARY,
                        got: canary,
                    });
                }
                // Re-stamp the allocated-state canary on every reuse (also
                // repairs corruption after reporting so an in-bounds free of
                // the freshly allocated block does not trip later).
                unsafe { *cp = SLAB_CANARY };
            }
        }

        ptr::NonNull::new(block)
    }

    /// Return `ptr` to its slab page and reclaim the page to the source if it
    /// becomes fully empty.
    // SAFETY: caller holds the lock; `ptr` came from this allocator and its
    // page header is intact.
    unsafe fn dealloc_block(&mut self, ptr: *mut u8, ci: usize, ctx: &P::Ctx) {
        let slab_size = SLAB_SIZES[ci];

        if cfg!(feature = "poison") {
            if slab_size >= 12 {
                let cp = unsafe { ptr.add(slab_size - 4) as *mut u32 };
                let canary = unsafe { *cp };
                if canary != SLAB_CANARY {
                    if canary == SLAB_FREED_CANARY {
                        panic!("slab double free: class={} block={:p}", slab_size, ptr,);
                    }
                    panic!(
                        "slab buffer overflow: class={} block={:p} canary={:#x}",
                        slab_size, ptr, canary,
                    );
                }
                // Mark the block as freed/free-list-owned so a second free is
                // distinguishable from a normal allocated block.
                unsafe { *cp = SLAB_FREED_CANARY };
            }
            let end = slab_size.saturating_sub(4);
            for off in 8..end {
                unsafe { *ptr.add(off) = POISON_BYTE };
            }
        }

        // Locate the page header: round ptr down to 4 KiB boundary.
        let page_base = (ptr as usize) & !(PAGE_SIZE - 1);
        let header = page_base as *mut SlabPageHeader;

        let was_full = unsafe { (*header).free_count } == 0;

        // Push block onto the page's intra-page free list.
        unsafe {
            *(ptr as *mut *mut u8) = (*header).free_head;
            (*header).free_head = ptr;
            (*header).free_count += 1;
        }

        if was_full {
            // Page went full -> partial: re-insert at list head.
            unsafe {
                (*header).next_partial = self.partial_pages[ci];
            }
            self.partial_pages[ci] = header;
        }

        // Reclaim fully-empty pages to the source.
        if unsafe { (*header).free_count } == unsafe { (*header).total_blocks } {
            unsafe { self.remove_from_partial(header, ci) };
            // Zero the header before freeing to catch accidental reuse.
            unsafe { ptr::write_bytes(header as *mut u8, 0, SLAB_HEADER_SIZE) };
            self.pages_reclaimed.fetch_add(1, Ordering::Relaxed);
            unsafe {
                self.source
                    .free_page(ptr::NonNull::new_unchecked(page_base as *mut u8), ctx)
            };
        }
    }

    /// Unlink `page` from `partial_pages[ci]`. O(n) in partial-list length.
    // SAFETY: caller holds the lock; `page` is linked in this class's list.
    unsafe fn remove_from_partial(&mut self, page: *mut SlabPageHeader, ci: usize) {
        if self.partial_pages[ci] == page {
            self.partial_pages[ci] = unsafe { (*page).next_partial };
            unsafe { (*page).next_partial = ptr::null_mut() };
            return;
        }
        let mut cur = self.partial_pages[ci];
        while !cur.is_null() {
            let next = unsafe { (*cur).next_partial };
            if next == page {
                unsafe {
                    (*cur).next_partial = (*page).next_partial;
                    (*page).next_partial = ptr::null_mut();
                }
                return;
            }
            cur = next;
        }
        debug_assert!(
            false,
            "remove_from_partial: page {:p} not found in class {} list",
            page, ci
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::{Cell, RefCell};
    use std::{
        alloc::{alloc_zeroed, dealloc, Layout as StdLayout},
        vec::Vec,
    };

    /// Bump-style source: every page is a fresh 4 KiB-aligned zeroed block,
    /// retained until drop. Tracks how many pages were freed back.
    struct TestSource {
        pages: RefCell<Vec<ptr::NonNull<u8>>>,
        frees: Cell<usize>,
    }

    impl TestSource {
        fn new() -> Self {
            TestSource {
                pages: RefCell::new(Vec::new()),
                frees: Cell::new(0),
            }
        }
    }

    impl Drop for TestSource {
        fn drop(&mut self) {
            let layout = StdLayout::from_size_align(PAGE_SIZE, PAGE_SIZE).unwrap();
            for page in self.pages.borrow_mut().drain(..) {
                // SAFETY: page came from alloc_zeroed with this layout.
                unsafe { dealloc(page.as_ptr(), layout) };
            }
        }
    }

    unsafe impl PageSource for TestSource {
        type Ctx = ();

        unsafe fn alloc_page(&self, _ctx: &Self::Ctx) -> Option<ptr::NonNull<u8>> {
            let layout = StdLayout::from_size_align(PAGE_SIZE, PAGE_SIZE).ok()?;
            // SAFETY: non-zero size.
            let p = unsafe { alloc_zeroed(layout) };
            let nn = ptr::NonNull::new(p)?;
            self.pages.borrow_mut().push(nn);
            Some(nn)
        }

        unsafe fn free_page(&self, _page: ptr::NonNull<u8>, _ctx: &Self::Ctx) {
            self.frees.set(self.frees.get() + 1);
        }
    }

    fn layout(size: usize, align: usize) -> Layout {
        Layout::from_size_align(size, align).unwrap()
    }

    #[test]
    fn class_boundaries() {
        // Requests are rounded up by REDZONE_TAIL (8 B) for the tail canary.
        assert_eq!(
            SlabAllocator::<TestSource>::class_index_for_layout(layout(7, 1)),
            Some(1)
        );
        assert_eq!(
            SlabAllocator::<TestSource>::class_index_for_layout(layout(8, 1)),
            Some(1)
        );
        assert_eq!(
            SlabAllocator::<TestSource>::class_index_for_layout(layout(0, 1)),
            Some(0)
        );
        assert_eq!(
            SlabAllocator::<TestSource>::class_index_for_layout(layout(2040, 1)),
            Some(25)
        );
        assert_eq!(
            SlabAllocator::<TestSource>::class_index_for_layout(layout(2041, 1)),
            None
        );
        assert_eq!(SlabAllocator::<TestSource>::class_size(25), 2048);
        assert_eq!(MAX_SLAB_SIZE, 2040);
    }

    #[test]
    fn alignment_and_blocks_per_page() {
        assert_eq!(SlabAllocator::<TestSource>::class_alignment(0), 8);
        assert_eq!(SlabAllocator::<TestSource>::class_alignment(1), 16);
        assert_eq!(SlabAllocator::<TestSource>::class_alignment(25), 2048);
        // 8-byte class: header 24 is already 8-aligned -> (4096-24)/8 = 509.
        assert_eq!(SlabAllocator::<TestSource>::blocks_per_page(0), 509);
        // 2048-byte class: blocks start at 2048 -> exactly one block.
        assert_eq!(SlabAllocator::<TestSource>::blocks_per_page(25), 1);
    }

    #[test]
    fn alloc_dealloc_single() {
        let mut a = SlabAllocator::new(TestSource::new(), ());
        // 56 + REDZONE_TAIL(8) = 64 -> class 5, guaranteed 64-byte alignment.
        let l = layout(56, 8);
        // SAFETY: single-threaded, valid ctx.
        let p = unsafe { a.alloc(l, &()) }.expect("alloc");
        assert_eq!(p.as_ptr() as usize % 64, 0);
        // SAFETY: p came from this allocator with l.
        unsafe { a.dealloc(p, l, &()) };
        let s = a.stats();
        assert_eq!(s.pages_allocated, 1);
        assert_eq!(s.pages_reclaimed, 1);
        assert_eq!(s.pages_live, 0);
    }

    #[test]
    fn many_allocations_span_pages_and_reclaim() {
        let mut a = SlabAllocator::new(TestSource::new(), ());
        // Class 1 (16 B) fits 254 blocks/page; 600 allocations span 3 pages.
        let l = layout(8, 8);
        let bpp = SlabAllocator::<TestSource>::blocks_per_page(1);
        let n = bpp * 2 + 10;
        let mut ptrs = Vec::new();
        for _ in 0..n {
            // SAFETY: single-threaded, valid ctx.
            ptrs.push(unsafe { a.alloc(l, &()) }.expect("alloc"));
        }
        assert!(a.stats().pages_allocated >= 3);
        for p in ptrs.drain(..) {
            // SAFETY: p came from this allocator with l.
            unsafe { a.dealloc(p, l, &()) };
        }
        let s = a.stats();
        assert!(s.pages_allocated >= 3);
        assert_eq!(s.pages_reclaimed, s.pages_allocated);
        assert_eq!(s.pages_live, 0);
    }

    #[test]
    fn page_leaves_and_reenters_partial_list() {
        let mut a = SlabAllocator::new(TestSource::new(), ());
        // Class 5 (64 B, align 64): (4096-64)/64 = 63 blocks/page.
        let ci = 5;
        // Payload below class size by REDZONE_TAIL so class_index selects ci.
        let l = layout(SlabAllocator::<TestSource>::class_size(ci) - 8, 8);
        let bpp = SlabAllocator::<TestSource>::blocks_per_page(ci);
        let mut ptrs = Vec::new();
        for _ in 0..bpp {
            // SAFETY: single-threaded.
            ptrs.push(unsafe { a.alloc(l, &()) }.expect("alloc"));
        }
        let page = ptrs[0].as_ptr() as usize & !(PAGE_SIZE - 1);
        // Page is full: absent from partial list.
        assert_eq!(a.page_in_partial_list(ci, page), Some(false));
        // Free one: page re-enters the partial list.
        // SAFETY: ptr from this allocator.
        unsafe { a.dealloc(ptrs.pop().unwrap(), l, &()) };
        assert_eq!(a.page_in_partial_list(ci, page), Some(true));
        // Drain the rest: page reclaimed and no longer partial.
        for p in ptrs.drain(..) {
            // SAFETY: p from this allocator.
            unsafe { a.dealloc(p, l, &()) };
        }
        assert_eq!(a.page_in_partial_list(ci, page), Some(false));
        assert_eq!(a.stats().pages_live, 0);
    }

    #[test]
    fn stats_are_not_double_counted() {
        let mut a = SlabAllocator::new(TestSource::new(), ());
        let l = layout(100, 8);
        let p1 = unsafe { a.alloc(l, &()) }.unwrap();
        let p2 = unsafe { a.alloc(l, &()) }.unwrap();
        assert_eq!(a.stats().pages_allocated, 1);
        unsafe { a.dealloc(p1, l, &()) };
        unsafe { a.dealloc(p2, l, &()) };
        let s = a.stats();
        assert_eq!(s.pages_allocated, 1);
        assert_eq!(s.pages_reclaimed, 1);
        assert_eq!(s.pages_live, 0);
    }

    #[cfg(feature = "poison")]
    mod poison {
        use super::*;

        #[derive(Default)]
        struct CountingDiag {
            uaf: Cell<usize>,
            canary: Cell<usize>,
        }

        impl Diagnostics for CountingDiag {
            fn use_after_free(&self, _ev: UseAfterFree) {
                self.uaf.set(self.uaf.get() + 1);
            }
            fn canary_overflow(&self, _ev: CanaryOverflow) {
                self.canary.set(self.canary.get() + 1);
            }
        }

        #[test]
        fn detects_use_after_free_on_reuse() {
            let mut a = SlabAllocator::new(TestSource::new(), CountingDiag::default());
            let l = layout(8, 8);
            // Keep one block live so the page is not reclaimed on free.
            let p = unsafe { a.alloc(l, &()) }.unwrap();
            let keeper = unsafe { a.alloc(l, &()) }.unwrap();
            unsafe { a.dealloc(p, l, &()) };
            // Corrupt the poison body of the freed block.
            unsafe { *p.as_ptr().add(10) = 0x41 };
            let q = unsafe { a.alloc(l, &()) }.expect("realloc");
            assert_eq!(q, p);
            assert_eq!(a.diag.uaf.get(), 1);
            assert_eq!(a.diag.canary.get(), 0);
            unsafe { a.dealloc(q, l, &()) };
            unsafe { a.dealloc(keeper, l, &()) };
        }

        #[test]
        fn detects_canary_overflow_on_reuse() {
            let mut a = SlabAllocator::new(TestSource::new(), CountingDiag::default());
            let l = layout(8, 8); // class 16, canary at offset 12.
            let p = unsafe { a.alloc(l, &()) }.unwrap();
            let keeper = unsafe { a.alloc(l, &()) }.unwrap();
            unsafe { a.dealloc(p, l, &()) };
            // Corrupt the tail canary of the freed block.
            unsafe { *(p.as_ptr().add(12) as *mut u32) = 0x1234_5678 };
            let q = unsafe { a.alloc(l, &()) }.expect("realloc");
            assert_eq!(q, p);
            assert_eq!(a.diag.canary.get(), 1);
            assert_eq!(a.diag.uaf.get(), 0);
            unsafe { a.dealloc(q, l, &()) };
            unsafe { a.dealloc(keeper, l, &()) };
        }

        #[test]
        fn reuse_repairs_reported_canary_corruption() {
            let mut a = SlabAllocator::new(TestSource::new(), CountingDiag::default());
            let l = layout(8, 8);
            let p = unsafe { a.alloc(l, &()) }.unwrap();
            let keeper = unsafe { a.alloc(l, &()) }.unwrap();
            unsafe { a.dealloc(p, l, &()) };
            unsafe { *(p.as_ptr().add(12) as *mut u32) = 0xCAFE_BABE };
            let q = unsafe { a.alloc(l, &()) }.expect("realloc");
            assert_eq!(a.diag.canary.get(), 1);
            // The allocator must have re-stamped the canary; freeing the
            // reused block must not panic on the stale corruption.
            unsafe { a.dealloc(q, l, &()) };
            unsafe { a.dealloc(keeper, l, &()) };
            assert_eq!(a.stats().pages_live, 0);
        }

        #[test]
        #[should_panic(expected = "slab double free")]
        fn double_free_is_rejected_with_poison() {
            let mut a = SlabAllocator::new(TestSource::new(), CountingDiag::default());
            let l = layout(8, 8);
            let p = unsafe { a.alloc(l, &()) }.unwrap();
            let _keeper = unsafe { a.alloc(l, &()) }.unwrap();
            unsafe { a.dealloc(p, l, &()) };
            unsafe { a.dealloc(p, l, &()) };
        }
    }
}
