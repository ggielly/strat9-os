# strat9-ipc-core

Scheduler-independent executable model of the Strat9 IPC v2 endpoint state machine.

It encodes endpoint states, message metadata and transitions as plain data so the protocol can be host-tested without a kernel.

## Build

```text
cargo build -p strat9-ipc-core
```
