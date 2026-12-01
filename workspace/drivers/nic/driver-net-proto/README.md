# driver-net-proto

IPC protocol types and opcodes for silo-hosted Strat9 network drivers.

It defines the fixed `repr(C)` request/reply headers exchanged between a userspace driver silo and the kernel stub.

## Build

```text
cargo build -p driver-net-proto
```
