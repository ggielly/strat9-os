# Changelog

<!-- AUTO-CHANGELOG:START -->

## Project stats

- **Total commits:** `1577`
- **Latest tag:** `0.1.0`
- **Repository:** [git.strat9-os.org](https://git.strat9-os.org/strat9-os/strat9-os)

## Recent commits (auto-generated)

- 2026-12-25 [`3e9a83f5`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/3e9a83f5ab4885d39fe534dfc0b35d7596710d90) docs: rename Bedrock kernel to Le_Socle
- 2026-12-25 [`fdc010c2`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/fdc010c22cd8b62e5d64220a79ba8fe800ce0b8b) docs(readme): expand OS concept and add console, top and silo screenshots
- 2026-12-25 [`d808f144`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/d808f144b060364d9c742348867309af9f71194d) docs(demo): regenerate published demo page with pointer throttle
- 2026-12-25 [`9774809a`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/9774809ab47b5fbfbbcdcfe76d88e63c3d72536b) usb(xhci): clear MSI IP before scanning the event ring (no lost completions)
- 2026-12-25 [`a0dbb978`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/a0dbb978f99dbefd1d41c349a585562e38a6cf16) demo(pointer): throttle browser pointer events to the HID queue; drop usb debug logs
- 2026-12-25 [`00ccd24f`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/00ccd24f49b992c88293145b6f01d7b605da88df) input: absolute tablet pointer flag through scheme and input server
- 2026-12-25 [`9e79eea2`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/9e79eea26d5d6a94907f4a08864afa43effff5d1) usb(xhci): high-half MMIO map, MSI event handling, short-packet reports, absolute tablet input
- 2026-12-25 [`0ec1d407`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/0ec1d407ac698b8965810499303539ce4e62452e) demo: attach usb-tablet/usb-kbd to guest, drop pointer smoothing (absolute pointer)
- 2026-12-25 [`e5f10095`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/e5f10095565e7e2afed0f5250676c51354e005df) usb(hid): enumerate composite HID, boot keyboard/mouse, absolute USB tablet
- 2026-12-25 [`a7bdf08a`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/a7bdf08a5a653b2d16114422b51e95e199c8b83c) usb(xhci): fix endpoint context, setup TRB, command slot id and event parsing; devices enumerate
- 2026-12-25 [`9f6a8678`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/9f6a867839f633711fa3eddca0a4f5291b158dfc) docs: update published documentation
- 2026-12-25 [`c1a4d2c6`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/c1a4d2c6fa22d59c42485499a7c9ff57b63fd75b) docs(readme): refresh screenshots and concise feature overview
- 2026-12-25 [`be3b5c91`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/be3b5c914091f73e6fb315f24ccf7221f8ddec14) docs: update published documentation
- 2026-12-25 [`109c5091`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/109c5091959df718e79b4acf1283e416ab9a2464) Merge branch 'feat/cursor-columns-complete': complete column management and cursor shapes
- 2026-12-25 [`be4b9099`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/be4b909903132d5c3ffa2447e653de10a4d32fdb) docs(gui): record QEMU verification of columns and cursor shapes
- 2026-12-25 [`743b83a5`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/743b83a5f572c366d7ddc67bc61b938310a0b8f4) feat(gui): complete column scrolling autofit persistence and cursor usage
- 2026-12-25 [`885badca`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/885badcac0530eba914b7c68e2194f5b16cb30f6) test(fork): add SMP COW refcount stress and fork benchmark (#43)
- 2026-12-25 [`890eda17`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/890eda17776b41e8815422e465b289b05e3b9353) feat(gui): extend cursor shape assets to full set
- 2026-12-25 [`3270504c`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/3270504c80353d1ff781304d41d4e03611fb0dec) feat(boot): safe FDT parser with node/property/reg lookup and platform device enumeration (#77)
- 2026-12-25 [`f7a6a8ae`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/f7a6a8ae93759b6e0f8a4f706e14bc14e06d1c2e) ci(memory): add optional MIRI job for userspace crates (#69)
- 2026-12-25 [`4e736ac2`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/4e736ac2267ae4238f8aba6c490253d36efb2d19) fix(riscv64): restore non-x86 kernel check (signal hints, TSC offset syscall gate)
- 2026-12-25 [`e2787d67`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/e2787d672884b4371a776630f45a7e26a5886654) usb(uhci): software port enable and valid QH/TD links; demo: step pointer moves (PS/2 relative path)
- 2026-12-25 [`ff167a98`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/ff167a982880f200f5291abe756441a26ff9b9a6) feat(elf): resolve dynamic symbols by name via DT_SYMTAB/DT_STRTAB (#66)
- 2026-12-25 [`db12e370`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/db12e3700a728ef924b7dd7157a5be36e84a3247) docs(memory): research note on zero-copy page guard patterns (#61)
- 2026-12-25 [`e0d0a7c2`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/e0d0a7c21ac95dab746796e39880d2169997f552) wip(kernel): preserve in-progress scheduler and AP CPUID fixes
- 2026-12-25 [`fbf01cf2`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/fbf01cf26fa8455be885dc378f71fef5e63f9833) demo: end sessions via POST (edge rejects DELETE)
- 2026-12-25 [`13cf9a6a`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/13cf9a6aa237ba88f82c0a53f849f03b7f30955a) fix(publish): drop bracket escapes in VHOST_SSH_ALIAS regex (bash ERE)
- 2026-12-24 [`62d80a28`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/62d80a28f8553108892252519983efc1974a94de) merge: add built-in shell to Lucarne terminal
- 2026-12-24 [`9e4ce6f9`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/9e4ce6f9af083470739f1b9890237a7ee565d2b1) fix(lucarne): add built-in local shell to Terminal
- 2026-12-24 [`38968984`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/38968984213f4a9ba828cf443bb882cb5a026ecd) fix(linker): align component entries to 8 bytes in linker scripts
- 2026-12-24 [`a3942a14`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/a3942a14555c630b5eb89e0ae3490334a19adb0f) merge: fix Linux ABI selftest stack overflow and L2 mirrors
- 2026-12-24 [`bdba0b74`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/bdba0b748e53b6c779a98e5869df506c78a2c331) test(kernel-l2): add Linux ABI mirror shims for namespaces and sockets
- 2026-12-24 [`33af0408`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/33af04086b7a2b86bd627473df5b70f33fe12d1e) fix(kernel): raise kernel stacks to 128 KiB to prevent nested-frame overflow
- 2026-12-24 [`4b542246`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/4b542246d8280e7f4e72718469dc51d12088dadb) Merge remote-tracking branch 'origin/main' into feat/column-resize-cursors
- 2026-12-24 [`a799ac66`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/a799ac66d9a3840266dc3716739c2197a69d17c5) docs(gui): record column resize and cursor shape QEMU verification
- 2026-12-24 [`b009bd50`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/b009bd509985456f480db2145e6e096fce4d1682) Merge branch 'feat/linux-abi' into main
- 2026-12-24 [`5caf2b40`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/5caf2b40f2f2cb56fb3acd21d13f47086c48566d) feat(gui): resizable window columns and resize cursor wiring
- 2026-12-24 [`5ea14e51`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/5ea14e5140c32881254e4d23db687074ccc4acf4) feat(gui): add resize cursor assets and protocol shapes
- 2026-12-24 [`21b7fe3d`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/21b7fe3d4ba5609ab2d17f753c6de01717e3ec83) docs(gui): record resize and dropdown menu QEMU verification
- 2026-12-24 [`1cb9ee8d`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/1cb9ee8d8b139c53ebfaf880e228792a1846d514) feat(gui): add 8-way window resize API and dropdown menus
- 2026-12-24 [`adb5cf32`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/adb5cf32f3a13c8ef4adde01bdd145e740f2b8d9) feat(io_uring): add hardware-polled AHCI IOPOLL path with O_DIRECT
- 2026-12-24 [`050b9919`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/050b991931d10781b4bf02b1fd27d79d2cc3beda) docs(io_uring): qualify software IOPOLL and hardware polling blockers
- 2026-12-24 [`51ac90ed`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/51ac90edd32f48db4a40065b374ba2ee06a8afcc) fix(sqpoll): arm idle window after spawn and remove debug traces
- 2026-12-24 [`cc526809`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/cc526809ae5668e983a2bd700802a1f6053d070c) docs(gui): record clock, taskbar and theme-switch QEMU verification
- 2026-12-24 [`9069ceef`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/9069ceef826aaf20b2a87616adb2a7a275135d47) feat(gui): complete clock, taskbar, start menu and theme rendering APIs
- 2026-12-24 [`9452d008`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/9452d00869931c8d589544e884487253ada53079) feat(io_uring): run SQPOLL polling on a dedicated kthread with wakeup control
- 2026-12-24 [`9420ba49`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/9420ba499077c5a5dbbfeedb6e8879b3a34f3a11) feat(signal,vfs): seccomp TRAP siginfo, VFS pipe poll wakeups and MSG_WAITFORONE
- 2026-12-24 [`c413d6d5`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/c413d6d543b6f6974fa20693d92cadd6d62c5620) feat(vfs): fallocate modes and splice/tee flag semantics plus syscalls
- 2026-12-24 [`0c42c979`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/0c42c979639617a5894c57cbe7f62e53f3d9b887) feat(netns): external interfaces, routes and cross-namespace forwarding
- 2026-12-24 [`cdedda87`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/cdedda8763bda9d74fa1d25edf2bc01352cdf2db) test(seccomp,io_uring): TSYNC thread propagation, ADDFD cross-process/socket and advanced io_uring paths

<!-- AUTO-CHANGELOG:END -->
