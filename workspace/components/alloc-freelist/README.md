# alloc-freelist

Minimal `no_std` free-list allocator macro for fixed-size static heaps.

`define_freelist_allocator!` generates a global allocator backed by a static byte array, suitable for freestanding components.

## Build

```text
cargo build -p alloc-freelist
```
