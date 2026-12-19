# strat9-slab-core

Zero-dependency `no_std` slab sub-allocator used by the strat9 kernel heap.

Features size classes (8 B .. 2048 B), per-page block carving with a page
header, partial-page lists, page reclaim, and optional poison/canary
corruption detection via the `poison` cargo feature.

The page source is injected through the `PageSource` trait, so the same
allocator runs in the kernel and in host unit tests.
