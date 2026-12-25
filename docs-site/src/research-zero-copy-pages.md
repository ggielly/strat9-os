# Research: Zero-copy page access patterns (issue #61)

Source: [Zero-Copy Pages in Rust: Or How I Learned To Stop Worrying And Love Lifetimes](https://redixhumayun.github.io/databases/2026/04/14/zero-copy-pages-in-rust.html)
by Zaid Humayun (2026-04-14), companion repo `redixhumayun/simpledb`.

## 1. Pattern summary

The article removes the copy between a buffer pool and its callers by returning **borrowed
views** over pinned page bytes instead of owned `Vec<u8>`:

```text
BufferFrame { page: RwLock<PageBytes> }
  -> PageReadGuard<'a>  { page: RwLockReadGuard<'a, PageBytes> }
  -> HeapPage<'a>       { header, line_pointers, record_space: &'a [u8] }
```

Two rules make it sound:

1. **Pinning = holding a guard.** The frame cannot be evicted or rewritten while the
   `RwLockReadGuard` is alive; the lifetime parameter ties every sub-slice to the guard,
   so the borrow checker forbids use-after-unpin.
2. **Aliasing XOR mutability.** The write path takes a single `RwLockWriteGuard` and
   re-parses a single `&mut [u8]` body instead of keeping overlapping field slices.

The benefit is O(1) reads with zero allocation; the cost is a lock held for the duration
of the caller's access and the inability to hold a guard across an async/blocking point.

## 2. Applicability to strat9-os

| Area | Current state | Verdict |
|------|---------------|---------|
| COW / `fork()` | Pages are shared, never copied until write fault (`memory/cow.rs`, `memory/ownership.rs`) | Already zero-copy; no change |
| VFS `Scheme::read/write` | Scheme writes directly into the caller's buffer (`vfs/scheme.rs:112,115`) | Already zero-copy at the boundary; the copy is inside each scheme, not at the VFS layer |
| IPC | Shared rings via mmap | Already zero-copy |
| Frame metadata | `MetaSlot` is a fixed 64-byte cache-line slot (`memory/frame.rs:436`) | Not a slotted page; pattern not applicable |
| Future page cache / block cache | Does not exist yet | **This is where the pattern applies** |

### Concrete design sketch (for a future page cache)

If strat9-os grows a kernel page cache (e.g. for a real filesystem or an executable
mmap file backing), the article's shape maps cleanly onto the existing ownership layer:

```rust
/// One cached physical page, pinned while a guard is alive.
pub struct CachedPage {
    frame: PhysFrame,                 // pin held by the cache, not by the guard
    bytes: RwLock<PageBytes>,         // PageBytes: [u8; PAGE_SIZE] wrapper
}

/// Read-side zero-copy view. Eviction cannot run until this drops.
pub struct PageReadGuard<'a> {
    page: RwLockReadGuard<'a, PageBytes>,
}

impl CachedPage {
    pub fn read(&self) -> PageReadGuard<'_> {
        PageReadGuard { page: self.bytes.read() }
    }
}

pub struct PageWriteGuard<'a> {
    page: RwLockWriteGuard<'a, PageBytes>,
}
```

Rules to keep the kernel invariants intact:

- The cache's own pin on `PhysFrame` must be released **before** deciding to evict, and
  eviction must re-check the `RwLock` (same double-check as the article's
  `BufferFrame`), so `COW_LOCK`/ownership rules are never bypassed.
- Guards must never be held across a blocking VM operation or an IRQ-enabled section;
  they are strictly short-lived, caller-borrowed views.
- DMA-mapped frames are excluded from the cache (`frame_flags::DMA`), since a borrowed
  view does not imply cache maintenance.

## 3. Recommendation

- **Adopt** the `PageReadGuard` / `PageWriteGuard` borrowing pattern for any future
  kernel page cache or buffer pool.
- **Do not** retrofit it onto the current `MetaSlot` metadata array (fixed-size struct,
  not a slotted page) or the VFS `Scheme` trait (already takes caller-owned slices).
- Revisit when a page-cache consumer lands; at that point add the guard types next to
  that cache, not in `memory/`.

## 4. Status

Research complete; no code change required in the current tree.
