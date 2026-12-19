# strat9-keymap

Shared keyboard decoding for Strat9: PS/2 set-1 scancodes to UTF-8.

It handles AZERTY/QWERTY layouts, AltGr and dead keys in `no_std`, so the kernel and input components agree on decoding.

## Build

```text
cargo build -p strat9-keymap
```
