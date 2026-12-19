# nic-queues

RX/TX descriptor ring abstractions shared by Strat9 network drivers.

Generic over descriptor traits, it owns ring bookkeeping and index arithmetic while drivers supply the descriptor layout.

## Build

```text
cargo build -p nic-queues
```
