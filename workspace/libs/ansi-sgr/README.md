# ansi-sgr

Allocation-free ANSI SGR foreground/background parser for Strat9 consoles.

It parses SGR parameter sequences into colour values without heap use, ready for `no_std` terminal renderers.

## Build

```text
cargo build -p ansi-sgr
```
