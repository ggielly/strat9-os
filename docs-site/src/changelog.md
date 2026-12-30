# Changelog

<!-- AUTO-CHANGELOG:START -->

## Project stats

- **Total commits:** `1661`
- **Latest tag:** `0.1.0-1660`
- **Repository:** [git.strat9-os.org](https://git.strat9-os.org/strat9-os/strat9-os)

## Recent commits (auto-generated)

- 2026-12-30 [`4cc04e25`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/4cc04e25d2a539b87d628d0308dc560cf8eb35ff) fix(timer,console): restore 1000 Hz scheduler tick and defer framebuffer presents to console task
- 2026-12-30 [`3df65425`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/3df65425ac5db7790a243656e72eb08c1d19331c) fix(serial): improve UART handling by introducing waiting state for byte transmission
- 2026-12-30 [`d2c5aed9`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/d2c5aed96c92570b5b98b89b8a823ecf16359130) docs: update published documentation
- 2026-12-30 [`9ca94d5b`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/9ca94d5b88aa7dc71db55db2d471be9352c75337) clean up unused dependencies across multiple Cargo.toml files and crates update
- 2026-12-30 [`09f57cfc`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/09f57cfc0b3c3bdc1376f9701f31838f7f562b30) fix(kernel): adapt serial code to uart_16550 0.10 API
- 2026-12-30 [`b407f528`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/b407f52840362e48fc8e8eefc4c31f70909e7c3c) fix(timer): restore single-CPU TSC synced flag and coarse tick fallback
- 2026-12-30 [`bdfe1e1f`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/bdfe1e1f01c1b2e26e1980e7e61291eb4abd1cb1) Merge remote-tracking branch 'origin/main'
- 2026-12-30 [`4ac176f5`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/4ac176f57e91726600821525ff86983a6efb2ad6) Merge branch 'feat/s9vm-vmotion'
- 2026-12-30 [`7f21a2d9`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/7f21a2d9d145ef0c072f7586e88f93008ce8ae6c) Merge branch 'feat/s9vm-display-console' into 'main'
- 2026-12-30 [`80395563`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/80395563848b1e7b6227148df244bad58c6a8aad) Merge branch 'timer-refactor'
- 2026-12-30 [`4712e963`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/4712e9639aad13af5d676cbe76b75cefd031b93a) fix(s9vm): repair planar VGA test fixes, document limits and 128 MiB EPT RAM risk
- 2026-12-30 [`56a7e577`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/56a7e577f0518acedfe461c6e473864dcae92d2e) Implement minimal kernel workqueue primitive
- 2026-12-30 [`fbbf06b7`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/fbbf06b7e3ecdb98d2f81fc00473a7d946f44453) refactor(logging): replace direct write calls with debug_log for better logging in lucarne and vasistas components refactor(s9vm-vmm): reduce GUEST_WATCHDOG_MS to improve responsiveness during guest boot attempts
- 2026-12-30 [`5b68bf89`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/5b68bf89e4e5b1ddc28e9c4828c7d193c2672da1) timer: avoid tickless halt when runnable work is pending
- 2026-12-30 [`563f42b3`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/563f42b3a3db959723b2abede49828869cea53f1) timer: tickless idle, ns accounting, itimer cpu time and hw split
- 2026-12-30 [`603a5ea4`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/603a5ea4861ab2dedb3b93cbc1a96ec1397c5cac) Merge remote-tracking branch 'origin/main' into feat/s9vm-l0-engine
- 2026-12-30 [`82c028e3`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/82c028e3fc01b97ecc292736887cb854cd04f07b) test(s9vm): share vectoring re-injection predicate and cover EPT/MSR/HLT exits
- 2026-12-30 [`e83c87b7`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/e83c87b7a406a47ccbb53351559b89e0465fec1a) feat(kstat): expose kernel statistics via /proc/kstat, shell and privilege counters
- 2026-12-30 [`baa00b1c`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/baa00b1c087f0d6af64e12bbdc4981cbb6d36451) fix(s9vm): reload PDPTEs from CR3 in the CR transition selftest
- 2026-12-30 [`2166609e`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/2166609e1b64bc7b9c4bd75380a2ba7b819df271) feat(kernel): add subsystem foundations for storage, IPC, scheduler, packaging and observability
- 2026-12-30 [`bbc6cc4b`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/bbc6cc4b407aa3a13727d45a662c995fdc91bad6) fix(s9vm): narrow remaining L0 gaps for Pc profile and port defaults
- 2026-12-30 [`2ab1aaf0`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/2ab1aaf0cf8c53a3acb09bc26d4a44c2cc00e003) feat(s9vm): planar VGA 16-color trap, REP execution and rendering
- 2026-12-30 [`2ad86f89`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/2ad86f89fb6e561dd4f5e8a6de9fa8169574e2f6) Merge branch 'fix/kmod-load-cleanup': free partially mapped KMOD pages
- 2026-12-30 [`b904a0f2`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/b904a0f2288e312baaa7628d97a8ce29ddb4f2d9) fix(kmod): free partially mapped module pages on load failure
- 2026-12-30 [`bfde35df`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/bfde35df19da7cdc5566d71b935ec5432bb21247) feat(s9vm): finish L0 fixes for CR transitions, events, MSRs, clocks and Pc defaults
- 2026-12-30 [`d3ef2856`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/d3ef28568ee7c3b7efba76d6fa6f03df91c6baef) docs(s9vm): record M0/M1 vMotion progress
- 2026-12-30 [`4ad47126`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/4ad47126b6aa28f99060904ca6ed4119fc45f18b) fix(s9vm): close migration/snapshot review gaps
- 2026-12-30 [`1f4c7570`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/1f4c75701f1f04c79eba1fdcb0e73d6e04ec678e) feat(errlog): expose /proc/errlog and shell command, record privilege denials
- 2026-12-30 [`2386116e`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/2386116e300006e0a90d843e98838ad037241eee) feat(privilege): wire action privileges into tasks, syscalls and audit
- 2026-12-30 [`82ecfc4a`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/82ecfc4a992378a609c4a87c968a8115899062c4) Merge branch 'feat/esxi-driver-model': ESXi-style driver model
- 2026-12-30 [`068fe636`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/068fe6368e454565748ae35ad05fbc95359c57c7) feat(s9vm): wire Linux bzImage 64-bit boot protocol through daemon
- 2026-12-30 [`2f9a0eed`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/2f9a0eed446236e9e799d610cd25af1f0b15549f) fix(s9vm): snapshot complete CPU state and export guest truth (M1-B review)
- 2026-12-30 [`b0b516ef`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/b0b516ef64e391849212974b5095e0cde4c24505) fix(s9vm): harden migration state machine and world gating (M1-C review)
- 2026-12-30 [`63caff3f`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/63caff3f169d474b55a6a0d2c924138330892388) fix(signal): drain ignored pending signals before delivering SIGSYS
- 2026-12-30 [`ad4dc956`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/ad4dc956a88e2e61668b47e9656af256e84fbe52) fix(s9vm): bound PCI restore state and align snapshot max with ABI
- 2026-12-30 [`61462bcf`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/61462bcf4cf7f546e1426f8a27574e2df17eb6fb) timer: per-cpu one-shot deadline queue and ns timebase
- 2026-12-30 [`8911cda0`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/8911cda04f5ee420124219d9c70009925509ef4b) feat(s9vm): cold local migration session foundation (M1-C)
- 2026-12-30 [`bc8a8e47`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/bc8a8e4728e0e307b530546a82f496d374903034) fix(s9vm): harden device state restore (M1-A review)
- 2026-12-30 [`5e6da886`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/5e6da88640e73834ec79b2d7cb5d7975bb5431dd) feat(s9vm): queue missed PIT ticks and redeliver one per EOI
- 2026-12-30 [`01a80d32`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/01a80d321189884b3321595739c28ba84d22ca30) fix(tools): cap TCG buffer and allow a smaller guest RAM in s9vm gate
- 2026-12-30 [`517436b7`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/517436b7c76b8c2326da97828ef6e3f02c4395ad) feat(s9vm): complete virtio transport and queue snapshot state
- 2026-12-30 [`a865af85`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/a865af8578dc0e3e1343bbd9d36ca2688410c599) feat(s9vm): save complete versioned virtio device state (M1-A)
- 2026-12-30 [`553da120`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/553da120c59ae05046626d5c85faa1242b09d446) feat(s9vm): persist complete CPU state in snapshots (M1-B)
- 2026-12-30 [`05a07fbc`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/05a07fbcdf44d6275a1f26767b38a53e864f0273) feat(s9vm): S9DEVS4 device snapshot with display devices and VGA palette
- 2026-12-30 [`03dc8a34`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/03dc8a340e39c906d3e78a914ba140f2f52d2aea) docs(s9vm): add vMotion implementation plan and agent rules
- 2026-12-30 [`ee448d75`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/ee448d752fb2ad2bf0c0f968887591912d473054) feat(s9vm): apply L0 engine fixes for CR0/CR4, CPUID, MSR, time and ports
- 2026-12-30 [`fe49878a`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/fe49878ab97ac3b5c744a7ef076298d1a1c90df3) fix(s9vm): repair vMotion foundation (M0)
- 2026-12-30 [`92994e43`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/92994e43973ba9c77c1ab9fbaf6811488b7f0562) feat(s9vm): advertise absolute pointer and send tablet events from canvas
- 2026-12-30 [`18044065`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/18044065ed409c6de06dc05f205e01344424cfa3) fix(review): keep reused framebuffer buffer and use kthreads after boot
- 2026-12-30 [`c3b112b7`](https://git.strat9-os.org/strat9-os/strat9-os/-/commit/c3b112b7e214d50243aaa54f0981c88e9011081b) feat(s9vm): ship Bochs DISPI/VBE SeaVGABIOS ROM

<!-- AUTO-CHANGELOG:END -->
