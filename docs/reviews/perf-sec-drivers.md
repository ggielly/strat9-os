# Performance & Security Review — Drivers

Branch: `review/perf-sec-drivers`
Scope: `workspace/drivers/**` (all NIC, net-core/buffers/queues, protocol, e1000,
intel-ethernet, iwlwifi, bus drivers). No edits outside drivers except this
requested report. `Cargo.lock` untouched.

## Fixes (all with regression tests)

| Crate / file | Severity | Finding | Status |
| --- | --- | --- | --- |
| `nic/nic-queues/src/lib.rs:119,232` | High | `RxRing`/`TxRing` exposed device-writable DMA memory through plain `&`/`&mut` references, so callers/LLVM could cache or alias volatile descriptor fields; `intel-ethernet` test referenced a missing volatile `load()`. Added volatile `load()`/`desc()` copies, volatile write-back `DmaDescMut` guard, `reset()`, and safe zero-count handling (no underflow/modulo-by-zero in `poll/advance/submit/setup_desc`). | Fixed |
| `nic/nic-queues/src/lib.rs` Send impls | Medium | Manual `Send` impls lacked a `Send` bound on the descriptor type; added `D: Send`. | Fixed |
| `nic/intel-ethernet/src/lib.rs:236` | High (baseline E0599) | Descriptor `load()` accessor absent; compile failure fixed by `nic-queues` volatile API. Descriptor wire layout/status bits pinned by tests. Removed unused import warning in `tests/descriptors.rs`. | Fixed |
| `nic/e1000/src/lib.rs:420-530` | High | RX error mask missed `SEQ/CXE/RXE` (and reserved error bits), allowing corrupted frames to reach the stack; oversized device-reported packet length was clamped/truncated instead of dropped. Now all error bits drop/recycle and lengths > `RX_BUF_SIZE` are rejected. | Fixed |
| `nic/e1000/src/lib.rs:582-642` | High | TX reclaim scanned TDH..tail (wrong direction), reset `tx_since_last_reclaim` on every transmit (watchdog could never trigger), `is_transmit_complete()` checked the next-free slot instead of the last submitted slot, and `wait_for_transmit()` had an unbounded spin. Added software `tx_clean`/`tx_pending` queue tracking, proper reclaim/status/error accounting, last-submitted completion check, bounded wait. | Fixed |
| `nic/e1000/src/lib.rs:736` | High | `reinit_hardware()` re-pointed hardware rings without resetting software tail state or re-arming RX descriptors, and did not restore `RAL0/RAH0` after reset (unreachable unicast on real parts). Now resets rings, rewrites RX buffer addresses/TX descriptors, restores RAL/RAH, and rebuilds filter state. | Fixed |
| `nic/e1000/src/lib.rs:init` | Medium | DMA allocations were not size/alignment/null validated (potential OOB `write_bytes`/descriptor cast UB) and failure paths leaked prior DMA regions. Added `alloc_dma_checked`, alignment/size checks, and cleanup on failure; RDLEN/TDLEN now use requested ring sizes. | Fixed |
| `nic/e1000/src/lib.rs` CPU write ordering | Medium | Ring/descriptor initialisation and setup now use volatile descriptor guards/fences before hardware is pointed at rings. | Fixed |
| `net/iwlwifi/src/transport.rs:497-560` | High | `load_firmware()` zeroed only **1 byte** of the 1792-byte `ContextInfo` (`write_bytes(0, 1)`), leaving stale DMA heap bytes in reserved/dump/config fields and DRAM map slots. Zeroes full struct, validates section counts, fences before publishing. | Fixed |
| `net/iwlwifi/src/transport.rs:723` | High | `wait_response()` popped a non-matching deferred packet and re-pushed it forever in `while let Some(... rx_poll_owned())` (infinite hang/DoS). Now scans deferred queue once and polls only hardware during wait loops. | Fixed |
| `net/iwlwifi/src/transport.rs:632` | High | RX descriptor status/length/header accesses were non-volatile (`read_unaligned`/deref) despite device DMA writes; payload truncation silently delivered partial frames. Now volatile byte-wise little-endian helpers, consumes/rejects oversized notifications instead of truncating, drops oversized vs. caller buffer. | Fixed |
| `net/iwlwifi/src/transport.rs` DMA init | High | RX ring/status/RX buffers were uninitialised DMA heap; TX/RX command and TFD writes were non-volatile and TX slots left stale bytes/padding in DMA-visible memory. Zero ring/status/RX buffers at init, use volatile writes everywhere for DMA tables/commands, zero TX slot/padding, validate DMA regions and `alloc_32bit` overflow, bound section counts and queue id, check short command responses and propagate legacy queue-enable failure. | Fixed |
| `net/iwlwifi/src/wpa2.rs:115` | High | `parse_eapol_key()` read 95 fixed bytes even when the EAPOL `body_len` was smaller, causing a panic (remote DoS) on malformed frames; now requires `body_len >= 95`. | Fixed |
| `net/iwlwifi/src/wpa2.rs:164,489` | High | MIC comparisons were timing-variable; replay checks were skipped for group handshake and for Msg3 after install (old GTK/keys could be reinstalled); a stray Msg1 could clobber keys of an installed session. Added constant-time MIC compare, replay checks for Msg3/group, state guard on Msg1, replay counter update. | Fixed |
| `net/iwlwifi/src/crypto/ccmp.rs:58` | Medium | Failed CCM authentication left decrypted plaintext in caller buffer; now zeroes on failure (and added regression assertion). | Fixed |
| `net/iwlwifi/src/crypto/aes.rs:245` | Medium | RFC 3394 unwrap left unauthenticated plaintext in output buffer on integrity failure and compared A non-constant-time; now constant-time compare and zeroes output on failure. | Fixed |
| `net/iwlwifi/src/dot11.rs:353` | Medium | `ccmp_unprotect()` allocated a Vec per RX frame; replaced with in-place decrypt/shift. Hardened `ccmp_aad`/`ccmp_nonce` against short frames, `IeWriter::raw` clamps length to 255 (no length/body mismatch), added bounds tests. | Fixed |
| `net/iwlwifi/src/mlme.rs:123` | Medium | Hidden-SSID scan accepted **any** SSID when `hidden=true`; now accepts only matching SSID or empty SSID for hidden. Auth/assoc responses lacked sender/BSSID validation; now require DA=STA, SA/BSSID=current BSS. | Fixed |
| `net/iwlwifi/src/device.rs:234,480,521` | High | Unprotected data frames were delivered after WPA2 installation (injection); device did not validate BSSID/DS direction for data frames, and `rx_eth` was unbounded. Now rejects unprotected non-EAPOL after connection, validates BSS/DS addresses, caps RX queue at 64, checks `receive_eth()` buffer before popping (no packet loss), rejects TX frames > `net_core::MTU`, and fixes CCMP PN increment direction (`pn[5]` LSB increment; previously wrapped non-monotonically after 255 frames). Safe payload slicing in `handle_notification`. | Fixed |
| `net/iwlwifi/src/config.rs:103` | Medium | `WifiConfig` derived `Debug` printing passphrase/PSK in clear; replaced with redacted `Debug` plus test. | Fixed |
| `bus/src/ts_nbus.rs` | High | `GpioPin` methods could deref null/overflow base or shift >=32 when unconfigured pins were used (public `bus_read/bus_write` skipped validation); added `is_configured` bounds/alignment guards, no-op safe accessors, and `validate_pins()` in public transactions. | Fixed |
| `bus/src/mips_cdmm.rs:113` | Medium | `device_read32/write32` computed `drb_offset + offset` without overflow/bounds guard (caller-supplied offset could wrap into MMIO window); now checked add + `check_user_offset`. | Fixed |
| `bus/src/mvebu_mbus.rs:167` | Medium | Unbounded window indices indexed `saved_wins` (panic) and MMIO beyond region; `setup_window` underflowed on `size < 64 KiB`. Clamped `num_wins`, bounds-checked read/setup/disable, saturating size field, valid-region guards. | Fixed |
| `bus/src/sun50i_de2.rs:107` | High | `SramConfig::apply_field` shifted by 32 when `owner_mask==0`; claim/release dereferenced unvalidated `ctrl_base+ctrl_offset` (null/overflow/unaligned pointer UB). Added validation and alignment/overflow checks. | Fixed |
| `bus/src/stm32_rifsc.rs:79` | Medium | Hardware `HWCFGR2` count up to 65535 could drive SECCFGR/CIDCFGR offsets far past the 0x1000 window (panic/panic backstop); validate count fits register window before enabling firewall ops. | Fixed |
| `bus/src/stm32_etzpc.rs` | Low | `release_access` accepted out-of-range firewall IDs; now validates like grant. | Fixed |
| `bus/src/qcom_ebi2.rs:99` | Medium | Timing fields were OR-shifted without field masks, letting oversized values bleed into adjacent register fields; mask each field to hardware width. | Fixed |
| `bus/src/ts_nbus.rs`, `hisi_lpc.rs`, `sunxi_rsb.rs`, `intel_ixp4xx_eb.rs`, `imx_weim.rs`, `bt1_apb.rs`, `bt1_axi.rs`, `stm32_rifsc.rs`, `sun50i_de2.rs`, `mips_cdmm.rs`, `da8xx_mstpri.rs`, `qcom_ebi2.rs`, `ti_sysc.rs`, `uniphier_system_bus.rs` | Medium | Public MMIO helpers/init paths could touch invalid `MmioRegion` (base 0) or unvalidated offsets; added `is_valid`/bounds guards, `checked_add`/saturating arithmetic, init failure returns. `uniphier set_bank` end alignment overflow fixed. | Fixed |
| `bus/src/scheme.rs:373` | Low | `parse_firewall_id` accepted `+3`/repeated `0x0x` prefixes; PCI cfg width accepted non-canonical `+4`/`04`; open allocated a handle id before capacity rejection. Hardened parsers and ordering. | Fixed |

## Checked with no issues found

- `workspace/drivers/nic/net-core/src/lib.rs`: `NetworkDevice` trait, MTU/media/error types; defaults sane.
- `workspace/drivers/nic/nic-buffers/src/lib.rs`: `DmaRegion` address selection/null sentinel; no OOB arithmetic in accessors. (`Send/Sync` remain broad by design for allocator-owned regions.)
- `workspace/drivers/nic/driver-net-proto/src/lib.rs`: wire structs/opcodes pinned by `tests/wire_protocol.rs`; no decode parser present (`NetIpcHeader` is layout-only).
- `workspace/drivers/nic/intel-ethernet/src/lib.rs`: legacy 8254x descriptor layouts/offsets/status bits match SDM and pinned by tests.
- `workspace/drivers/bus/src/{arm_integrator_lm,brcmstb_gisb,mmio,moxtet,omap_l3_noc,omap_l3_smx,omap_ocp2scp,probe,qcom_ssc_block_bus,simple_pm_bus,stm32_firewall,tegra_aconnect,tegra_gmi,ti_pwmss,uniphier_system_bus,vexpress_config}.rs`: MMIO bounds use `MmioRegion` checked volatile access; input parsers in `moxtet/ts_nbus/scheme` bounds-checked; `qcom_ssc_block_bus` mapping/timeouts verified by tests. (Noted residual below for `arm_cci`, `omap_l3_noc`, `sun50i` platform pointers.)
- `workspace/drivers/bus/src/{arm_cci,bt1_apb,bt1_axi,da8xx_mstpri,hisi_lpc,imx_aipstz,imx_weim,intel_ixp4xx_eb,mips_cdmm,mvebu_mbus,omap_l3_noc,omap_l3_smx,omap_ocp2scp,qcom_ebi2,qcom_ssc_block_bus,stm32_etzpc,stm32_rifsc,sunxi_rsb,tegra_aconnect,tegra_gmi,ti_pwmss,ti_sysc,uniphier_system_bus,vexpress_config}.rs`: reviewed; fixes above applied.

## Residual / unfixed risks (documented)

- **iwlwifi SNonce entropy**: `device.rs::make_snonce()` is deterministic from public counters (`hw_rev`, `eapol`, `beacons`). Driver core has no kernel RNG access; strongly recommend wiring CSPRNG from kernel glue (README item 4). Medium; unfixed in this crate scope.
- **iwlwifi AES timing**: table-based AES-128 is explicitly not constant-time (`crypto/aes.rs` header). Side-channel hardening needs bitsliced/constant-time AES; out of minimal-fix scope.
- **Secret zeroization**: `KeyMaterial` remains `Copy` (public API compatibility) and `WifiConfig`/`Wpa2Supplicant` secrets are not wiped on drop; `Debug` leaking passphrase/PSK was fixed. Low-Medium; unfixed.
- **iwlwifi PN wrap / TX command queue**: `next_pn()` corrects ordering but does not reject 48-bit wrap/rekey exhaustion; command queue has no read-index fullness tracking beyond data queue response tracking. Low.
- **iwlwifi RX MPDU descriptor heuristic**: `strip_rx_mpdu()` still tries 24/28/32/0 offsets; full firmware-descriptor parsing depends on validation against real AX201 firmware. Low/known limitation.
- **iwlwifi config parser**: `parse_string` maps UTF-8 bytes to Latin-1 chars and `[roam]` keys are accepted without validation; hardware config skews for non-ASCII SSIDs. Low.
- **iwlwifi `cmd.rs` scan**: `scan_request` channel `active` flag currently has a no-op expression (`if active {0} else {0}`); command protocol layouts are unvalidated on hardware. Low (not changed to avoid speculative firmware ABI edits).
- **iwlwifi / e1000 DMA teardown**: allocations use `DmaRegion` with no stored allocator pointer/Drop; hot-unplug/teardown does not free DMA regions (init failure paths in e1000 now clean up, iwlwifi still leaks on some failure paths). Medium resource leak on long-lived hotplug; requires allocator ownership refactor.
- **e1000 reset timeout**: `reinit_hardware()` ignores reset polling timeout (API returns `()`), and `wait_for_transmit()` returns after bounded spins without signalling timeout; caller cannot distinguish timeout from success. Low.
- **MMIO panic backstop**: `MmioRegion` asserts on invalid/out-of-range access. Driver `read_reg/write_reg` paths validate `check_user_offset`, but some non-scheme public helper methods still assume platform-supplied valid bases/ranges (e.g. `arm_cci::add_port` arbitrary `base_offset` validated at use; `omap_l3_noc::handle_target_error` target offset not bounds-checked; `sun50i` platform config now validated). Low; platform-trusted API.
- **Stm32 firewall semantics**: `etzpc::grant_access` only checks A7NS state (no hardware state change); `rifsc` validates counts/offsets but assumes register window 0x1000. Hardware behavioral validation remains needed.

## Verification

Baseline known blocker was `E0599 no method named load found for RxRing<LegacyRxDesc>` in
`intel-ethernet`; now fixed and tests compile.

Required non-bus suite (exit 0):
```
cargo test --target x86_64-unknown-linux-gnu --all-targets --all-features \
  -p nic-queues -p net-core -p nic-buffers -p driver-net-proto \
  -p intel-ethernet -p iwlwifi-ax201 -p e1000
```
Result: **0 failed** — driver-net-proto 3, e1000 5, intel-ethernet 1 + 10,
iwlwifi-ax201 47, nic-queues 4, net-core 0, nic-buffers 0 (70 passed).

Bus suite: baseline host command fails **before driver code** with exit 101:
`strat9-syscall`'s `workspace/components/syscall/src/arch/x86_64.rs` lacks
`syscall0..syscall6` stubs on `x86_64-unknown-linux-gnu` (pre-existing,
outside permitted scope; no driver edit can fix it). With temporary local
stub functions (uncommitted, reverted before commit), the exact package test:
```
cargo test --target x86_64-unknown-linux-gnu --all-targets --all-features -p strat9-bus-drivers
```
exited **0**: 10 lib + brcmstb_gisb 5 + firewall_scheme 4 + moxtet 6 +
qcom_ssc_block_bus 5 + security_hardening 7 + stat_scheme 3 + sun50i_de2 5 +
ts_nbus 8 + vexpress_config 4 (57 passed). Without the temporary stubs the
same command exits 101 at `strat9-syscall` compilation.

No Cargo.lock changes.
