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

// Heap allocator: slab sub-allocator + VM-backed large-allocation path.
//
// Small allocations (effective size <= 2048 B) come from per-size-class slab
// free lists.  Each slab class draws whole pages from the buddy allocator and
// carves them into fixed-size blocks.  Freed blocks return to the slab free
// list, so the buddy's page counter stabilises after warm-up instead of
// growing on every tiny allocation.
//
// Large allocations (> 2048 B) go through the kernel vmalloc backend:
// virtually contiguous, physically fragmented, and independent from
// high-order physically contiguous buddy blocks.
//
// Lock ordering : SLAB_ALLOC (outer) may call the frame-allocation helpers.
// Those helpers can hit a CPU-local cache (no global buddy lock) or fall back
// to the global buddy lock as needed.

use crate::{
    arch::xshim::PhysAddr,
    memory,
    sync::{IrqDisabledToken, SpinLock},
};
use core::{
    alloc::{GlobalAlloc, Layout},
    ptr,
};

use strat9_slab_core::{
    CanaryOverflow, Diagnostics, PageSource, SlabAllocator, UseAfterFree, MAX_SLAB_SIZE,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KernelHeapBackend {
    Slab,
    Vmalloc,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KernelHeapAllocError {
    InvalidLayout,
    /// [`GlobalAlloc`] large path uses vmalloc, which only guarantees 4 KiB alignment.
    AlignmentExceedsKernelPage {
        align: usize,
    },
    SlabRefillFailed {
        effective: usize,
        class_size: usize,
    },
    Vmalloc(memory::vmalloc::VmallocError),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KernelHeapFailureSnapshot {
    pub backend: KernelHeapBackend,
    pub requested_size: usize,
    pub align: usize,
    pub effective_size: usize,
    pub error: KernelHeapAllocError,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SlabDiagSnapshot {
    pub pages_allocated: usize,
    pub pages_reclaimed: usize,
    pub pages_live: usize,
}

#[inline]
pub(crate) fn classify_kernel_heap_backend(layout: Layout) -> KernelHeapBackend {
    // A small payload with an alignment above the selected class's guaranteed
    // alignment (e.g. size=1024, align=1024) cannot be served by the slab:
    // class_index_for_layout returns None and the old size-only check forced
    // an expect() panic on a perfectly valid Layout. Route every layout the
    // slab cannot represent to the 4 KiB-aligned vmalloc backend instead.
    if layout.size() <= MAX_SLAB_SIZE && KernelSlab::class_index_for_layout(layout).is_some() {
        KernelHeapBackend::Slab
    } else {
        KernelHeapBackend::Vmalloc
    }
}

// =============================================================================
// Slab allocator adapter
//
// Build with `--features heap-poison` to enable the crate's poison/canary
// corruption detection (off by default). The crate reports findings through
// `KernelHeapDiag`, which reproduces the historic serial diagnostics.
// =============================================================================

struct KernelPageSource;

unsafe impl PageSource for KernelPageSource {
    type Ctx = IrqDisabledToken;

    unsafe fn alloc_page(&self, token: &IrqDisabledToken) -> Option<ptr::NonNull<u8>> {
        let frame = memory::allocate_frame(token).ok()?;
        let virt = super::phys_to_virt(frame.start_address.as_u64()) as *mut u8;
        ptr::NonNull::new(virt)
    }

    unsafe fn free_page(&self, page: ptr::NonNull<u8>, token: &IrqDisabledToken) {
        let phys = super::virt_to_phys(page.as_ptr() as u64);
        let frame = memory::frame::PhysFrame {
            start_address: PhysAddr::new(phys),
        };
        memory::free_frame(token, frame);
    }
}

struct KernelHeapDiag;

impl Diagnostics for KernelHeapDiag {
    fn use_after_free(&self, ev: UseAfterFree) {
        let slab_size = ev.slab_size;
        let block = ev.block;
        let off = ev.offset;
        let [b0, b1, b2, b3] = ev.bytes;
        let task = crate::process::current_task_clone();
        let task_name = task.as_ref().map(|t| t.name.as_str()).unwrap_or("<none>");
        crate::serial_println!(
            "\x1b[1;31m[HEAP] USE-AFTER-FREE: slab[{}] block={:#x} off={} bytes=[{:02x} {:02x} {:02x} {:02x}] task={}\x1b[0m",
            slab_size,
            block as u64,
            off,
            b0,
            b1,
            b2,
            b3,
            task_name
        );
        // Best-effort frame-pointer walk of the allocating stack.
        #[cfg(target_arch = "x86_64")]
        {
            let mut rbp: u64;
            unsafe {
                core::arch::asm!("mov {}, rbp", out(reg) rbp, options(nomem, nostack, preserves_flags));
            }
            for depth in 0..8 {
                if rbp == 0 {
                    break;
                }
                let ret = unsafe { core::ptr::read_volatile((rbp + 8) as *const u64) };
                let next = unsafe { core::ptr::read_volatile(rbp as *const u64) };
                crate::serial_println!("[HEAP] UAF-BT[{}] ret={:#x}", depth, ret);
                if next <= rbp {
                    break;
                }
                rbp = next;
            }
        }
    }

    fn canary_overflow(&self, ev: CanaryOverflow) {
        crate::serial_println!(
            "\x1b[1;31m[HEAP] CANARY OVERFLOW: slab[{}] block={:#x} expected={:#x} got={:#x}\x1b[0m",
            ev.slab_size,
            ev.block as u64,
            ev.expected,
            ev.got
        );
    }
}

type KernelSlab = SlabAllocator<KernelPageSource, KernelHeapDiag>;

static SLAB_ALLOC: SpinLock<KernelSlab> =
    SpinLock::new(SlabAllocator::new(KernelPageSource, KernelHeapDiag));

static LAST_HEAP_FAILURE: SpinLock<Option<KernelHeapFailureSnapshot>> = SpinLock::new(None);

/// Returns the slab lock address for deadlock tracing.
pub fn debug_slab_lock_addr() -> usize {
    &SLAB_ALLOC as *const _ as usize
}

/// Register slab lock for E9 trace (call from init).
pub fn debug_register_slab_trace() {
    crate::sync::debug_set_trace_slab_addr(debug_slab_lock_addr());
}

// ---------------------------------------------------------------------------
// GlobalAlloc implementation
// ---------------------------------------------------------------------------

pub struct LockedHeap;

unsafe impl GlobalAlloc for LockedHeap {
    /// Performs the alloc operation.
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        try_alloc_kernel_heap(layout).unwrap_or(ptr::null_mut())
    }

    /// Performs the dealloc operation.
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if ptr.is_null() {
            return;
        }
        match classify_kernel_heap_backend(layout) {
            KernelHeapBackend::Slab => {
                // --- slab path: return block to free list ---
                let ci = KernelSlab::class_index_for_layout(layout)
                    .expect("slab dealloc for unservable layout");
                let _cpu = crate::arch::percpu::current_cpu_index();
                let _irq_enabled = crate::arch::interrupts_enabled();
                #[cfg(debug_assertions)]
                if !_irq_enabled {
                    let effective = layout.size().max(layout.align());
                    use core::sync::atomic::{AtomicUsize, Ordering};
                    static HEAP_D_COUNT: AtomicUsize = AtomicUsize::new(0);
                    let n = HEAP_D_COUNT.fetch_add(1, Ordering::Relaxed);
                    if n % 100 == 0 {
                        crate::e9_println!(
                            "HEAP-D cpu={} irq=0 size={} ci={} n={}",
                            _cpu,
                            effective,
                            ci,
                            n
                        );
                    }
                }
                // Catch layout mismatches where a vmalloc pointer is freed with
                // a small layout (classify_kernel_heap_backend routes to Slab).
                // This means the caller passed a different layout to dealloc than
                // was used for alloc : a GlobalAlloc contract violation.
                #[cfg(debug_assertions)]
                {
                    let addr = ptr as u64;
                    if addr >= crate::memory::vmalloc::VMALLOC_VIRT_START
                        && addr < crate::memory::vmalloc::VMALLOC_VIRT_END
                    {
                        crate::serial_println!(
                            "[heap][bug] slab dealloc: ptr {:#x} is in vmalloc range : layout mismatch",
                            addr
                        );
                        debug_assert!(
                            false,
                            "slab dealloc with vmalloc pointer : alloc/dealloc layout mismatch"
                        );
                    }
                }
                let mut slab = SLAB_ALLOC.lock();
                slab.with_mut_and_token(|s, token| unsafe {
                    s.dealloc(ptr::NonNull::new_unchecked(ptr), layout, token)
                });
            }
            KernelHeapBackend::Vmalloc => {
                // vmalloc path: free via the vmalloc arena
                let addr = ptr as u64;
                if addr >= crate::memory::vmalloc::VMALLOC_VIRT_START
                    && addr < crate::memory::vmalloc::VMALLOC_VIRT_END
                {
                    let ok = crate::sync::with_irqs_disabled(|token| {
                        crate::memory::free_kernel_virtual(ptr, token)
                    });
                    if !ok {
                        crate::serial_println!(
                            "[heap][leak] vmalloc free: no live mapping at {:#x} (wrong base or double-free?)",
                            addr
                        );
                    }
                } else {
                    // Pointer is outside the vmalloc arena with a large-allocation
                    // layout : nothing is freed (GlobalAlloc contract violation).
                    crate::serial_println!(
                        "[heap][leak] vmalloc dealloc: ptr {:#x} outside vmalloc arena [{:#x}..{:#x}]",
                        addr,
                        crate::memory::vmalloc::VMALLOC_VIRT_START,
                        crate::memory::vmalloc::VMALLOC_VIRT_END,
                    );
                    #[cfg(debug_assertions)]
                    debug_assert!(
                        false,
                        "vmalloc dealloc with out-of-range pointer : memory leaked"
                    );
                }
            }
        }
    }
}

fn record_heap_failure(
    layout: Layout,
    effective: usize,
    backend: KernelHeapBackend,
    error: KernelHeapAllocError,
) -> KernelHeapAllocError {
    *LAST_HEAP_FAILURE.lock() = Some(KernelHeapFailureSnapshot {
        backend,
        requested_size: layout.size(),
        align: layout.align(),
        effective_size: effective,
        error,
    });
    error
}

pub fn last_heap_failure_snapshot() -> Option<KernelHeapFailureSnapshot> {
    *LAST_HEAP_FAILURE.lock()
}

pub fn slab_diag_snapshot() -> SlabDiagSnapshot {
    let stats = SLAB_ALLOC.lock().stats();
    SlabDiagSnapshot {
        pages_allocated: stats.pages_allocated,
        pages_reclaimed: stats.pages_reclaimed,
        pages_live: stats.pages_live,
    }
}

/// Number of slab size classes.
pub const SLAB_NUM_CLASSES: usize = KernelSlab::sizes().len();

/// Block size in bytes for slab class `ci`.
///
/// Panics in debug if `ci >= SLAB_NUM_CLASSES`.
#[inline]
pub fn slab_class_size(ci: usize) -> usize {
    KernelSlab::class_size(ci)
}

/// Guaranteed alignment in bytes for slab class `ci`.
///
/// This is the largest power-of-two divisor of the class size.
#[inline]
pub fn slab_class_alignment(ci: usize) -> usize {
    KernelSlab::class_alignment(ci)
}

/// Number of blocks that fit in one buddy page for slab class `ci`.
///
/// Accounts for the page header at the base of each page.
#[inline]
pub fn slab_blocks_per_page(ci: usize) -> usize {
    KernelSlab::blocks_per_page(ci)
}

/// Returns whether the slab page at `page_base` is currently present in the
/// partial-page list for class `ci`.
///
/// Returns `None` if the slab allocator lock is contended. Intended for
/// shell/debug validation, not for allocator hot paths.
pub fn slab_page_in_partial_list(ci: usize, page_base: u64) -> Option<bool> {
    let guard = SLAB_ALLOC.try_lock()?;
    guard.page_in_partial_list(ci, page_base as usize)
}

/// Fallible heap entry point with explicit backend-aware errors.
///
/// Kernel code that can recover from allocation failure should prefer this API
/// over `Box`/`Vec`/`GlobalAlloc`, which eventually route to
/// [`alloc_error_handler`] and remain fatal by language contract.
#[inline]
pub unsafe fn try_alloc_kernel_heap(layout: Layout) -> Result<*mut u8, KernelHeapAllocError> {
    // Effective size must satisfy both the size and alignment requirements.
    let effective = layout.size().max(layout.align());
    // `Layout` constructors guarantee a non-zero alignment; keep the power-of-two
    // check as a defensive guard for any malformed caller input.
    if !layout.align().is_power_of_two() {
        return Err(record_heap_failure(
            layout,
            effective,
            classify_kernel_heap_backend(layout),
            KernelHeapAllocError::InvalidLayout,
        ));
    }
    // Large heap path uses vmalloc, which only aligns to 4 KiB pages.
    if classify_kernel_heap_backend(layout) == KernelHeapBackend::Vmalloc && layout.align() > 4096 {
        return Err(record_heap_failure(
            layout,
            effective,
            KernelHeapBackend::Vmalloc,
            KernelHeapAllocError::AlignmentExceedsKernelPage {
                align: layout.align(),
            },
        ));
    }
    let boot_reg = crate::silo::debug_boot_reg_active();
    if boot_reg {
        crate::serial_println!(
            "[trace][heap] alloc enter effective={} size={} align={}",
            effective,
            layout.size(),
            layout.align()
        );
    }

    let result = match classify_kernel_heap_backend(layout) {
        KernelHeapBackend::Slab => {
            // --- slab path ---
            let ci = KernelSlab::class_index_for_layout(layout)
                .expect("slab alloc for unservable layout");
            // Race/corruption diagnostic: log alloc when IRQs disabled (rate-limited).
            let _cpu = crate::arch::percpu::current_cpu_index();
            let _irq_enabled = crate::arch::interrupts_enabled();
            #[cfg(debug_assertions)]
            if !_irq_enabled {
                use core::sync::atomic::{AtomicUsize, Ordering};
                static HEAP_A_COUNT: AtomicUsize = AtomicUsize::new(0);
                let n = HEAP_A_COUNT.fetch_add(1, Ordering::Relaxed);
                if n % 100 == 0 {
                    crate::e9_println!(
                        "HEAP-A cpu={} irq=0 size={} ci={} n={}",
                        _cpu,
                        effective,
                        ci,
                        n
                    );
                }
            }
            if boot_reg {
                crate::serial_println!(
                    "[trace][heap] alloc slab ci={} slab_size={} lock={:#x}",
                    ci,
                    KernelSlab::class_size(ci),
                    &SLAB_ALLOC as *const _ as usize
                );
            }
            let mut slab = SLAB_ALLOC.lock();
            if boot_reg {
                crate::serial_println!("[trace][heap] alloc slab lock acquired");
            }
            let ptr = slab.with_mut_and_token(|s, token| unsafe { s.alloc(layout, token) });
            match ptr {
                Some(p) => p.as_ptr(),
                None => {
                    return Err(record_heap_failure(
                        layout,
                        effective,
                        KernelHeapBackend::Slab,
                        KernelHeapAllocError::SlabRefillFailed {
                            effective,
                            class_size: KernelSlab::class_size(ci),
                        },
                    ));
                }
            }
        }
        KernelHeapBackend::Vmalloc => {
            // --- vmalloc path (large allocation) ---
            if boot_reg {
                crate::serial_println!("[trace][heap] alloc vmalloc size={}", effective);
            }

            crate::sync::with_irqs_disabled(|token| {
                crate::memory::allocate_kernel_virtual(effective, token).map_err(|error| {
                    record_heap_failure(
                        layout,
                        effective,
                        KernelHeapBackend::Vmalloc,
                        KernelHeapAllocError::Vmalloc(error),
                    )
                })
            })?
        }
    };

    Ok(result)
}

#[global_allocator]
static HEAP_ALLOCATOR: LockedHeap = LockedHeap;

/// Compatibility facade over the current global kernel heap policy.
///
/// Callers that need an explicit heap allocation entry point, rather than
/// relying on `Box`/`Vec`/`GlobalAlloc`, should use this helper. The selected
/// backend remains the current heap policy:
/// - small allocations -> slab
/// - large allocations -> vmalloc
#[inline]
pub unsafe fn alloc_kernel_heap(layout: Layout) -> *mut u8 {
    try_alloc_kernel_heap(layout).unwrap_or(ptr::null_mut())
}

/// Free memory previously returned by [`alloc_kernel_heap`].
#[inline]
pub unsafe fn dealloc_kernel_heap(ptr: *mut u8, layout: Layout) {
    HEAP_ALLOCATOR.dealloc(ptr, layout);
}

fn log_common_oom_header(layout: Layout, effective: usize) {
    let cpu = crate::arch::percpu::current_cpu_index();
    let irq_enabled = crate::arch::interrupts_enabled();
    let tid = crate::process::current_task_id()
        .map(|t| t.as_u64())
        .unwrap_or(0);
    let current_task = crate::process::current_task_clone();
    let task_name = current_task
        .as_ref()
        .map(|t| t.name.as_str())
        .unwrap_or("<none>");

    crate::serial_println!(
        "[heap][oom] cpu={} irq={} tid={} task={} size={} align={} effective={}",
        cpu,
        irq_enabled,
        tid,
        task_name,
        layout.size(),
        layout.align(),
        effective
    );
}

fn log_buddy_snapshot() -> Option<(usize, usize, usize)> {
    // Phase 1: read the allocator stats and release the buddy lock BEFORE any
    // heap allocation (`String::from` / `write!` / `serial_println!`), so no
    // allocation happens while the guard is live.
    let snapshot = if let Some(guard) = crate::memory::buddy::get_allocator().try_lock() {
        guard.as_ref().map(|alloc| {
            let (total_pages, allocated_pages) = alloc.page_totals();
            let free_pages = total_pages.saturating_sub(allocated_pages);
            let fail_counts = crate::memory::buddy::buddy_alloc_fail_counts_snapshot();
            (total_pages, allocated_pages, free_pages, fail_counts)
        })
    } else {
        crate::serial_println!("[heap][oom] buddy: allocator locked");
        return None;
    };
    // Guard dropped here.

    let Some((total_pages, allocated_pages, free_pages, fail_counts)) = snapshot else {
        crate::serial_println!("[heap][oom] buddy: allocator uninitialized");
        return None;
    };

    crate::serial_println!(
        "[heap][oom] buddy: total={} alloc={} free={}",
        total_pages,
        allocated_pages,
        free_pages
    );

    let mut fail_line = alloc::string::String::from("[heap][oom] buddy_fail_by_order:");
    for (i, &count) in fail_counts.iter().enumerate() {
        use core::fmt::Write;
        let _ = write!(fail_line, " o{}={} ", i, count);
    }
    crate::serial_println!("{}", fail_line);
    Some((total_pages, allocated_pages, free_pages))
}

fn log_heap_failure_policy(layout: Layout) {
    match last_heap_failure_snapshot() {
        Some(snapshot) => {
            crate::serial_println!(
                "[heap][oom] last_failure backend={:?} requested={} align={} effective={} error={:?}",
                snapshot.backend,
                snapshot.requested_size,
                snapshot.align,
                snapshot.effective_size,
                snapshot.error
            );
            if snapshot.requested_size != layout.size() || snapshot.align != layout.align() {
                crate::serial_println!(
                    "[heap][oom] note=last_heap_failure does not exactly match current layout; using best-effort context"
                );
            }
        }
        None => crate::serial_println!("[heap][oom] last_heap_failure unavailable"),
    }
}

/// Allocates error handler.
#[alloc_error_handler]
fn alloc_error_handler(layout: Layout) -> ! {
    let effective = layout.size().max(layout.align());
    let pages_needed = (effective.saturating_add(4095)) / 4096;
    let order = if pages_needed == 0 {
        0
    } else {
        pages_needed.next_power_of_two().trailing_zeros() as u8
    };
    log_common_oom_header(layout, effective);

    if effective <= MAX_SLAB_SIZE {
        crate::serial_println!(
            "[heap][oom] backend=slab effective={} class_max={} refill_order=0",
            effective,
            MAX_SLAB_SIZE
        );
        log_heap_failure_policy(layout);
        if let Some((total_pages, _, free_pages)) = log_buddy_snapshot() {
            crate::serial_println!(
                "[heap][oom] slab-refill pages={} buddy_order={}",
                pages_needed,
                order
            );
            if free_pages > (total_pages / 4) {
                crate::serial_println!(
                    "[heap][oom] diagnosis=slab order-0 refill failed despite remaining free pages \
                     ({} free pages): allocator pressure, zone exhaustion, or transient allocator state",
                    free_pages,
                );
            }
        }
    } else {
        crate::serial_println!(
            "[heap][oom] backend=vmalloc request_pages={} legacy_buddy_order_hint={}",
            pages_needed,
            order
        );
        log_heap_failure_policy(layout);
        if let Some(snap) = last_heap_failure_snapshot() {
            if let KernelHeapAllocError::AlignmentExceedsKernelPage { align } = snap.error {
                crate::serial_println!(
                    "[heap][oom] diagnosis=layout alignment {} B exceeds 4 KiB page alignment guaranteed by vmalloc heap path",
                    align
                );
            }
        }
        match crate::memory::vmalloc::last_failure_snapshot() {
            Some(snapshot) => {
                crate::serial_println!(
                    "[heap][oom] vmalloc_last_failure size={} pages={} error={:?}",
                    snapshot.size,
                    snapshot.pages,
                    snapshot.error
                );
                match snapshot.error {
                    crate::memory::vmalloc::VmallocError::SizeExceedsPolicy {
                        requested,
                        max_allowed,
                    } => {
                        crate::serial_println!(
                            "[heap][oom] diagnosis=vmalloc policy limit exceeded requested={} max_allowed={}",
                            requested,
                            max_allowed
                        );
                    }
                    crate::memory::vmalloc::VmallocError::VirtualRangeExhausted => {
                        crate::serial_println!(
                            "[heap][oom] diagnosis=kernel virtual allocation arena exhausted or fragmented"
                        );
                    }
                    crate::memory::vmalloc::VmallocError::PhysicalMemoryExhausted => {
                        crate::serial_println!(
                            "[heap][oom] diagnosis=vmalloc could not acquire enough physical pages"
                        );
                    }
                    crate::memory::vmalloc::VmallocError::MetadataAllocationFailed => {
                        crate::serial_println!(
                            "[heap][oom] diagnosis=vmalloc metadata allocation failed"
                        );
                    }
                    crate::memory::vmalloc::VmallocError::KernelMapFailed => {
                        crate::serial_println!(
                            "[heap][oom] diagnosis=kernel page-table mapping failed during vmalloc"
                        );
                    }
                    crate::memory::vmalloc::VmallocError::ZeroSize => {
                        crate::serial_println!("[heap][oom] diagnosis=zero-sized vmalloc request");
                    }
                }
            }
            None => {
                crate::serial_println!("[heap][oom] vmalloc_last_failure unavailable");
            }
        }
        let _ = log_buddy_snapshot();
    }
    crate::serial_println!(
        "[heap][oom] policy=fatal_global_alloc_path use try_alloc_kernel_heap()/allocate_kernel_virtual() on recoverable paths"
    );
    panic!("fatal kernel heap allocation failure: {:?}", layout)
}

/// Dump heap and buddy allocator diagnostics to the serial console.
///
/// Safe to call from the shell or debug tooling. Prints:
/// - Total/allocated/free pages
/// - Per-order buddy free list head counts
/// - Buddy allocation failure counts by order (fragmentation indicator)
/// - Slab free list head pointers
pub fn dump_diagnostics() {
    crate::serial_println!("[heap][diag] === Heap Diagnostics ===");

    // Buddy allocator stats.
    //
    // Snapshot everything needed into stack arrays while the try_lock guard is
    // held, then drop it BEFORE formatting: no `alloc::`/`String` allocation
    // may happen under the buddy guard.
    let buddy_locked;
    let buddy_stats = if let Some(guard) = crate::memory::buddy::get_allocator().try_lock() {
        buddy_locked = false;
        guard.as_ref().map(|alloc| {
            let (total_pages, allocated_pages) = alloc.page_totals();
            let mut zones =
                [crate::memory::buddy::ZoneStats::empty(); crate::memory::zone::ZoneType::COUNT];
            let zone_count = alloc.zone_snapshot(&mut zones);
            let mut free_heads = [[(0usize, 0usize); crate::memory::zone::MAX_ORDER + 1];
                crate::memory::zone::ZoneType::COUNT];
            let mut frag = [[0usize; crate::memory::zone::MAX_ORDER + 1];
                crate::memory::zone::ZoneType::COUNT];
            for zi in 0..zone_count {
                let zone = alloc.get_zone(zi);
                for order in 0..=crate::memory::zone::MAX_ORDER {
                    free_heads[zi][order] = (
                        zone.free_list_count_for(
                            order as u8,
                            crate::memory::zone::Migratetype::Unmovable,
                        ),
                        zone.free_list_count_for(
                            order as u8,
                            crate::memory::zone::Migratetype::Movable,
                        ),
                    );
                }
                for order in 1..=crate::memory::zone::MAX_ORDER {
                    frag[zi][order] = zone.fragmentation_score(order as u8, zones[zi].cached_pages);
                }
            }
            (
                total_pages,
                allocated_pages,
                zones,
                zone_count,
                free_heads,
                frag,
            )
        })
    } else {
        buddy_locked = true;
        None
    };
    // Guard (if any) dropped here.

    if buddy_locked {
        crate::serial_println!("[heap][diag] buddy: allocator locked (retry later)");
    } else if let Some((total_pages, allocated_pages, zones, zone_count, free_heads, frag)) =
        buddy_stats
    {
        crate::serial_println!(
            "[heap][diag] buddy: total={} pages, allocated={} pages, free={} pages",
            total_pages,
            allocated_pages,
            total_pages.saturating_sub(allocated_pages)
        );

        for info in zones.iter().take(zone_count) {
            crate::serial_println!(
                "[heap][diag] zone={:?} state={:?} managed={} present={} reserved={} free={} cached={} cu/cm={}/{} avail={} segments={}/{} pageblocks=u{}/m{} u_free={} m_free={} watermarks={}/{}/{} reserve={} largest_order={:?}",
                info.zone_type,
                info.pressure(),
                info.managed_pages,
                info.present_pages,
                info.reserved_pages,
                info.free_pages,
                info.cached_pages,
                info.cached_unmovable_pages,
                info.cached_movable_pages,
                info.available_after_reserve_pages(),
                info.segment_count,
                info.segment_capacity,
                info.unmovable_pageblocks,
                info.movable_pageblocks,
                info.unmovable_free_pages,
                info.movable_free_pages,
                info.watermark_min,
                info.watermark_low,
                info.watermark_high,
                info.lowmem_reserve_pages,
                info.largest_free_order
            );
        }

        // Per-zone free list heads by migratetype.
        for zi in 0..zone_count {
            let info = zones[zi];
            let mut line = alloc::string::String::from("[heap][diag] ");
            use core::fmt::Write;
            let _ = write!(line, "zone={:?} free_heads:", info.zone_type);
            for order in 0..=crate::memory::zone::MAX_ORDER {
                let (unmovable, movable) = free_heads[zi][order];
                if unmovable > 0 || movable > 0 {
                    let _ = write!(line, " o{}=u{}/m{} ", order, unmovable, movable);
                }
            }
            crate::serial_println!("{}", line);

            let mut frag_line = alloc::string::String::from("[heap][diag] ");
            let _ = write!(frag_line, "zone={:?} frag:", info.zone_type);
            for order in 1..=crate::memory::zone::MAX_ORDER {
                let _ = write!(frag_line, " o{}={}%", order, frag[zi][order]);
            }
            crate::serial_println!("{}", frag_line);
        }
    }

    // Buddy failure counts
    let fail_counts = crate::memory::buddy::buddy_alloc_fail_counts_snapshot();
    let mut has_fails = false;
    for (i, &count) in fail_counts.iter().enumerate() {
        if count > 0 {
            has_fails = true;
        }
        crate::serial_println!("[heap][diag] buddy_fail[{}]: {}", i, count);
    }
    if has_fails {
        crate::serial_println!(
            "[heap][diag] => non-zero buddy_fail counts indicate fragmentation pressure"
        );
    }

    // Slab stats
    {
        let stats = SLAB_ALLOC.lock().stats();
        crate::serial_println!(
            "[heap][diag] slab: pages_allocated={} pages_reclaimed={} pages_live={}",
            stats.pages_allocated,
            stats.pages_reclaimed,
            stats.pages_live
        );
    }
    if let Some(guard) = SLAB_ALLOC.try_lock() {
        for ci in 0..SLAB_NUM_CLASSES {
            let (page_count, free_blocks) = guard.partial_stats(ci);
            if page_count == 0 {
                continue;
            }
            crate::serial_println!(
                "[heap][diag] slab[{}]: partial_pages={} free_blocks={}",
                KernelSlab::class_size(ci),
                page_count,
                free_blocks
            );
        }
    } else {
        crate::serial_println!("[heap][diag] slab: locked (retry later)");
    }

    // Contiguous-physical allocation telemetry
    {
        let d = crate::memory::phys_contiguous_diag();
        crate::serial_println!(
            "[heap][diag] phys_contiguous: pages_allocated={} pages_freed={} pages_live={} alloc_failures={}",
            d.pages_allocated,
            d.pages_freed,
            d.pages_live,
            d.alloc_fail_count
        );
    }

    if let Some(snapshot) = last_heap_failure_snapshot() {
        crate::serial_println!(
            "[heap][diag] last_heap_failure: backend={:?} requested={} align={} effective={} error={:?}",
            snapshot.backend,
            snapshot.requested_size,
            snapshot.align,
            snapshot.effective_size,
            snapshot.error
        );
    }

    crate::memory::vmalloc::dump_diagnostics();

    crate::serial_println!("[heap][diag] === End Diagnostics ===");
}
