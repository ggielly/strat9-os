# strat9-elf-core

Pure `no_std` ELF64/x86-64 parsing layer used by the Strat9 bootloader and kernel.

It provides bounds-checked readers for headers, program headers, section headers and symbol tables without any allocation or OS dependency.

## Build

```text
cargo build -p strat9-elf-core
```
