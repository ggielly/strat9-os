# Strat9-OS
[![Discord](https://img.shields.io/badge/Discord-Join%20Server-5865F2?logo=discord&logoColor=white)](https://discord.gg/89me63F3Y)

Strat9-OS is a modular microkernel operating system written in Rust, built around a strict separation between a small privileged kernel and isolated userspace services. The Ring 0 kernel, **Le_Socle**, owns only the mechanisms that must be trusted: virtual memory and copy-on-write frame management, per-CPU scheduling, interrupt and exception routing, capability enforcement, IPC transport selection and the ELF loader.

Everything else runs in Ring 3 inside **Silos**: address-space-isolated processes whose access to resources is gated by capabilities. A Silo hosts one or more **Strates** — composable system services such as filesystems, the network stack, device drivers, the Vasistas window server and the Lucarne desktop shell. Silos communicate through a layered IPC stack (typed synchronous ports, lock-free shared rings and MMU-shared channels) and expose resources through Plan 9–style schemes mounted into a unified VFS tree (`/`, `/proc`, `/sys`, `/srv`, `/dev`, `/net`, `/ram`, …). Applications can run natively (ELF, WASM) or through compatibility layers such as the Linux ABI shim and the `s9vm` DOS/virtualization subsystem.

The system boots through UEFI: the bootloader loads the kernel and an initfs of Strate binaries, then `strate-init` starts the system Silos and launches the Lucarne desktop. A Chevron kernel/admin shell, the `top` system monitor and the `silo` management commands remain available for diagnostics and live Silo control. x86_64 is the primary target, with an experimental RISC-V port under way.

> Active development — not production-ready; the ABI is not yet stable.

## Screenshots

| | |
|---|---|
| ![Login and application launcher](doc/screenshot-login.png) | ![Lucarne desktop](doc/screenshot-desktop.png) |
| Login / launcher | Lucarne desktop (Windows 95 theme) |
| ![Start menu](doc/screenshot-start-menu.png) | ![Files manager](doc/screenshot-files.png) |
| Start menu | Files manager |
| ![Terminal shell](doc/screenshot-terminal.png) | ![Settings](doc/screenshot-settings.png) |
| Built-in terminal shell | Settings |
| ![Task Manager](doc/screenshot-task-manager.png) | ![Chevron console](doc/screenshot-console.png) |
| Task Manager — processes, PIDs and memory | Chevron console (`ls`, `uptime`, `ps`) |
| ![System monitor](doc/screenshot-top.png) | ![Silo list](doc/screenshot-silo.png) |
| `top` system monitor — CPU, memory, scheduler and tasks | `silo list` — states, memory and Strates |

## Features

- **Kernel (Le_Socle)** — `#![no_std]` Ring 0; SMP per-CPU scheduler (RT/FAIR/IDLE); buddy + slab/vmalloc allocators with copy-on-write; 4-level paging; APIC timers; UEFI boot; ACPI; IDT/exceptions/backtraces; capability manager; VFS scheme router; ELF loader; POSIX signals and timers; optional Linux ABI shim.
- **IPC** — transport manager with three paths (TypeSafe, lock-free rings, MMU migration); synchronous ports, channels, semaphores, shared rings; capability-gated resources.
- **Silos & Strates** — isolated Ring 3 processes communicating by IPC; Plan 9–style schemes; VFS (`/proc`, `/sys`, RamFS, EXT4); userspace drivers and services.
- **Drivers** — PCI, VirtIO (GPU, block, net), PS/2, USB UHCI, e1000/e1000e NICs, serial/VGA; RISC-V port (PLIC, SBI, VirtIO MMIO, Sv39).
- **Networking** — IPv4 TCP/UDP/ICMP stack, DHCP, DNS, telnet, sockets, e1000/virtio NIC support.
- **Desktop (Lucarne)** — Win95/Serenity/CDE themes, login screen, taskbar, Start menu, virtual desktops, window resizing, notifications, terminal with built-in shell, and ~20 apps (Files, Notepad, Calculator, Search, Task Manager, Settings, Image Viewer, Media Player, Disk Map, Device Manager, Event Viewer, Disk Management, Config Editor, Maintenance, Shortcuts, Recycle Bin, Widgets, Help).
- **Console & diagnostics** — Chevron shell and `console-admin` over the framebuffer/serial console; `top` live system monitor (CPU, memory, scheduler, tasks); `silo list/info/top/logs` management; `mem`, `lspci`, `dmesg`, `health`.
- **DOS / virtualization** — `s9vm` executes 16-bit DOS/FreeDOS guests (`.COM`/`.EXE`) with BIOS emulation; VMX/SVM support.
- **Testing & tooling** — host L1/L2 tests, QEMU selftests, MIRI CI job, ELF fuzzing, mdBook documentation.

## Architecture

- **Le_Socle** — minimal Ring 0 microkernel.
- **Silos** — isolated Ring 3 execution units communicating through IPC.
- **Strates** — network stack, filesystems, drivers, GUI, etc. hosted in Silos.
- **Schemes & capabilities** — Plan 9–style resource model gated by capabilities.

Detailed design and specifications live in [`docs-site/`](docs-site/) and [`docs/`](docs/).

## Build & run

Prerequisites: the pinned Rust nightly from [`rust-toolchain.toml`](rust-toolchain.toml), QEMU, and OVMF.

```sh
rustup toolchain install
rustup component add rust-src rustc-dev llvm-tools
rustup target add x86_64-unknown-none x86_64-unknown-uefi

# Build and boot the UEFI image (recommended)
cargo make bootloader-uefi
cargo make uefi-image
cargo make run-uefi
```

Other useful targets:

```sh
cargo make qemu-tests          # build selftest ISO and boot it in QEMU
make -f Makefile.riscv check   # RISC-V kernel check
make -f Makefile.riscv kernel  # RISC-V release build
```

The UEFI bootloader targets `x86_64-unknown-uefi`; default build/run remains x86_64.

## Hardware support

Tested booting on QEMU, VMware Workstation and a Lenovo ThinkPad X13. See [`HARDWARE.md`](HARDWARE.md) for supported drivers, platforms and future targets.

## Repository layout

- `workspace/kernel/` — Le_Socle kernel
- `workspace/components/` — Silo applications and services (Lucarne, Chevron, strates)
- `workspace/drivers/` — bus and NIC driver crates
- `workspace/bootloader/` — UEFI bootloader (primary)
- `workspace/abi/` — shared boot and syscall ABI definitions
- `workspace/kernel-l2-tests/` — host-side tests compiling kernel modules verbatim
- `docs-site/` — published mdBook documentation; `docs/` — design documents; `doc/` — screenshots and engineering logs
- `sdk/` — musl SDK and relibc shim; `tools/` — build and helper scripts

## Documentation

- [Architecture](docs-site/src/architecture.md)
- [Memory model](docs-site/src/memory-model.md)
- [IPC mechanisms](docs-site/src/ipc-mechanisms.md)
- [Syscall reference](docs-site/src/syscalls.md)
- [ABI overview](docs-site/src/abi.md)
- [Silo system](docs-site/src/silo.md)
- [Console graphique s9vm (v1, état implémenté)](doc/s9vm-display-console.md)

## License

GPLv3 — see `THIRD_PARTY_LICENCES.txt` for third-party components. Thanks to all authors!
