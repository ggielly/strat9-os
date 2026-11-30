# strat9-abi

Stable, `no_std` ABI definitions shared between the Strat9 kernel and its userspace components.

It covers syscall numbers, error codes, flags, IPC message layouts and codecs, networking and VMM wire types. The crate is dependency-light (zerocopy, bitflags) and is the single source of truth for every on-wire structure.

## Build

```text
cargo build -p strat9-abi
```
