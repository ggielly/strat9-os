# nic-buffers

DMA buffer and region abstractions shared by Strat9 network drivers.

It defines `DmaRegion` and the `DmaAllocator` trait, keeping physical/IOVA address handling out of individual drivers.

## Build

```text
cargo build -p nic-buffers
```
