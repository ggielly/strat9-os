# Changelog

<!-- AUTO-CHANGELOG:START -->

## Project stats

- **Total commits:** `1559`
- **Latest tag:** `0.1.0-1559`
- **Repository:** [git.strat9-os.org](https://git.strat9-os.org/strat9-os/strat9-os)

## Recent commits (auto-generated)

- 2026-12-29 [`c59fcbc5`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/c59fcbc5b128a107d152b740c4dc6d78dfc4ce2c) tools: add cross-platform release script
- 2026-12-29 [`99d1c965`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/99d1c965df4aff3025bdebf30dcf841b71f0ab84) fix(s9vm): correct the APIC address and INIT command of the smpauto BSP
- 2026-12-29 [`cca186ac`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/cca186ac1cdb7b2c8b6f357ef05b3a7fc101cf94) fix(s9vm): honour the 16-bit default operand size in MMIO emulation
- 2026-12-29 [`d1dfdcd8`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/d1dfdcd8187fe29e73990077b92448ff89bc1b97) fix(serial): wait for the port in early boot instead of dropping the line
- 2026-12-28 [`2059993a`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/2059993a0391f8063f6482a502a37e8a12ce9048) fix(s9vm): time-slice long guests, drop the SYS_VMM_RUN timeout
- 2026-12-28 [`e69af404`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/e69af4041a5140aab7303b6e8d7e2b14907ff01c) test(s9vm): add long-running guest reproduction (currently red)
- 2026-12-28 [`b3870a0c`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/b3870a0cedf140c9eba4dd8f1cdbeb9720e8c620) fix(s9vm): use primary MSR-bitmap control, skip CSTAR on Intel
- 2026-12-28 [`6adc37ba`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/6adc37ba99af75ee43b982a0c1a6681ce65e7c9e) fix(s9vm): skip INVEPT on CPUs outside VMX operation
- 2026-12-28 [`ce2dfc7f`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/ce2dfc7f44763fd367bbfa751b73a31885453808) Refactor HTTP API and enhance file management
- 2026-12-28 [`ab8323e1`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/ab8323e1bbd033bb362dcf9dcab7d5a086e63b5e) feat: add resolution management and display mode selection
- 2026-12-25 [`a1556b5c`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/a1556b5c8756a588ef9e419506baa456f2b458fe) Refactor scheduler and timer operations for dynamic TIMER_HZ
- 2026-12-25 [`8cac674a`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/8cac674a88a589af269c7ba736b8104b2dfeb4c4) docs(site): refresh generated site after Le_Socle rename
- 2026-12-25 [`f57dfa0b`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/f57dfa0b2ab572c2fa44199f3cf471bc16a24973) docs: rename Bedrock kernel to Le_Socle
- 2026-12-25 [`161dd60c`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/161dd60cd34da4c24f2dd5bfdb914f23ad53f61d) docs(readme): expand OS concept and add console, top and silo screenshots
- 2026-12-25 [`5f7f082e`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/5f7f082ed7b719541dc4060a20062a073f15963d) docs(demo): regenerate published demo page with pointer throttle
- 2026-12-25 [`6abf790a`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/6abf790a7ea06b9d9645a4c2636d1a4c36a0e5c9) usb(xhci): clear MSI IP before scanning the event ring (no lost completions)
- 2026-12-25 [`399ba01c`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/399ba01c778198b70c0ab099424a4fc4be3002eb) demo(pointer): throttle browser pointer events to the HID queue; drop usb debug logs
- 2026-12-25 [`16beaf09`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/16beaf09d454c063ef55a67369fdca40dff6c457) input: absolute tablet pointer flag through scheme and input server
- 2026-12-25 [`d756e5c5`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/d756e5c51c32104e5f6fa949dfdfdd967ff8af98) usb(xhci): high-half MMIO map, MSI event handling, short-packet reports, absolute tablet input
- 2026-12-25 [`cd6e3ef1`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/cd6e3ef1e7e3ca154aa21cd33fd9d0cc50561ae5) demo: attach usb-tablet/usb-kbd to guest, drop pointer smoothing (absolute pointer)
- 2026-12-25 [`a1449b44`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/a1449b4468c9706f5b8218051b37a585c6c8e546) usb(hid): enumerate composite HID, boot keyboard/mouse, absolute USB tablet
- 2026-12-25 [`c0d87f2d`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/c0d87f2dfe026b8d6f585e02b86a5a308dcc5487) usb(xhci): fix endpoint context, setup TRB, command slot id and event parsing; devices enumerate
- 2026-12-25 [`d5758151`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/d5758151258eba8b005fa31b5b6eb471fc7e355f) docs: update published documentation
- 2026-12-25 [`ff12a881`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/ff12a881d482f5fdae63382b0f92431be361f2a8) docs(readme): refresh screenshots and concise feature overview
- 2026-12-25 [`a949b5f9`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/a949b5f95aaec0bebef2420514e37bf0bc8596fa) docs: update published documentation
- 2026-12-25 [`fc85dde9`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/fc85dde919a91164548b26314c42a43439a68675) Merge branch 'feat/cursor-columns-complete': complete column management and cursor shapes
- 2026-12-25 [`06d99cce`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/06d99ccef80f4e05bfeea8569976e73474ac0d6e) feat(gui): complete column scrolling autofit persistence and cursor usage
- 2026-12-25 [`4067d4ca`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/4067d4ca4428b10febb10eef1be6b4fc9e79f01a) test(fork): add SMP COW refcount stress and fork benchmark (#43)
- 2026-12-25 [`608a160b`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/608a160b51b6b3f74f9cd3b6e342ad28f0d69927) feat(gui): extend cursor shape assets to full set
- 2026-12-25 [`6a5fd729`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/6a5fd72941a1fc898d794f54e93a12a72925b3ef) feat(boot): safe FDT parser with node/property/reg lookup and platform device enumeration (#77)
- 2026-12-25 [`37872201`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/378722016f973ce72f1cd5b31f04b75637285468) ci(memory): add optional MIRI job for userspace crates (#69)
- 2026-12-25 [`6809c7a6`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/6809c7a6e5623135168a9b1736cb46379c5534bf) fix(riscv64): restore non-x86 kernel check (signal hints, TSC offset syscall gate)
- 2026-12-25 [`ec977590`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/ec977590370a48bb74291c67119eac1b3d39ff03) usb(uhci): software port enable and valid QH/TD links; demo: step pointer moves (PS/2 relative path)
- 2026-12-25 [`e926bcd1`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/e926bcd12da6eb3cd1bf0e5df6fadd214c74605a) feat(elf): resolve dynamic symbols by name via DT_SYMTAB/DT_STRTAB (#66)
- 2026-12-25 [`01c18e34`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/01c18e3402d67d9b9e9b9bd0ee71de4d458ce919) docs(memory): research note on zero-copy page guard patterns (#61)
- 2026-12-25 [`59c81415`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/59c8141598aafddadee4203f9fe1748bd96dae65) wip(kernel): preserve in-progress scheduler and AP CPUID fixes
- 2026-12-25 [`262d60e4`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/262d60e4852c41e7f23bd0005d72196dc9315ada) demo: end sessions via POST (edge rejects DELETE)
- 2026-12-25 [`d4756258`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/d4756258d172f2930a4c3f945cecec9e12ecb117) fix(publish): drop bracket escapes in VHOST_SSH_ALIAS regex (bash ERE)
- 2026-12-24 [`a94d7485`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/a94d748537f372aeb7957cd90b0627567cee096e) merge: add built-in shell to Lucarne terminal
- 2026-12-24 [`fff01d21`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/fff01d219d48df8afd0fe2b5a71ab98e43d9df31) fix(lucarne): add built-in local shell to Terminal
- 2026-12-24 [`f7f5f078`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/f7f5f078316f090e1a31930c8996e52d525f62f5) fix(linker): align component entries to 8 bytes in linker scripts
- 2026-12-24 [`77728082`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/777280824c719a4826134cf4bbdc69feed1cedb2) merge: fix Linux ABI selftest stack overflow and L2 mirrors
- 2026-12-24 [`aee97934`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/aee97934e043d1733c30ff9d0ca5df85bc7b4631) test(kernel-l2): add Linux ABI mirror shims for namespaces and sockets
- 2026-12-24 [`ac00cebd`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/ac00cebd6d8250a8e49e3a233b9274b377ab8dce) fix(kernel): raise kernel stacks to 128 KiB to prevent nested-frame overflow
- 2026-12-24 [`a00f0da8`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/a00f0da838c5d787f23781e5d14a4c1f5df2c5d7) Merge remote-tracking branch 'origin/main' into feat/column-resize-cursors
- 2026-12-24 [`726de576`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/726de576b2ae7b7636e0529c9ba7f4ff1feb3f08) Merge branch 'feat/linux-abi' into main
- 2026-12-24 [`3447f488`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/3447f48881cf758417ad2eca0a39c2c50ae73b83) feat(gui): resizable window columns and resize cursor wiring
- 2026-12-24 [`0f4053f8`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/0f4053f89be5e545c4e97c4b78da0bd29017eab0) feat(gui): add resize cursor assets and protocol shapes
- 2026-12-24 [`26a53500`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/26a53500bf19dcab66e0daeee654aacea5067f0f) feat(gui): add 8-way window resize API and dropdown menus
- 2026-12-24 [`ede1b245`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/ede1b24506e8f4f3ab5da00b1de3e482fb50a615) feat(io_uring): add hardware-polled AHCI IOPOLL path with O_DIRECT

<!-- AUTO-CHANGELOG:END -->
