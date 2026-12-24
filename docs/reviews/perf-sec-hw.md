# Hardware / ACPI / Bus / Bluetooth Performance & Security Review

Branch: `review/perf-sec-hw` (worktree `src/strat9-os/wt-hw`)
Scope: `workspace/kernel/src/hardware/**`, `workspace/kernel/src/acpi/**`,
`workspace/components/strate-bus/**`, `workspace/components/bt/strate-bt/**`.
Note: `strate-bt` lives under `workspace/components/bt/strate-bt` in this tree.
`workspace/kernel/src/hardware/storage/volmgr.rs` was reviewed read-only only
(owned by another worker) and was not modified. `Cargo.lock` and manifests were
not modified.

## Module checklist

### Hardware (`workspace/kernel/src/hardware/**`)
- `mod.rs` — init order, idempotence, error handling — reviewed.
- `amdgpu/mod.rs`, `amdgpu/regs.rs` — BAR/MMIO, CRTC programming, VRAM sizing — reviewed/fixed (BAR validation, memory mapping, memory space enable).
- `ec.rs` — EC wait/poll bounds, locking, detection — reviewed; residual below.
- `iommu.rs` — domain lifecycle, IOVA map/unmap/translate, reserved regions, fault queue — reviewed/fixed.
- `pci_client.rs` — PCI config access, inventory parsing, capability walk, BAR parsing — reviewed/fixed.
- `nic/mod.rs` — registry, IRQ dispatch, data-plane polling, TX flush — reviewed/fixed (default device removal cleanup).
- `nic/common.rs` — E1000 probe/MMIO, `KernelDma`, adapter glue — reviewed/fixed.
- `nic/data_plane.rs` — RX/TX queue compatibility paths — reviewed/fixed.
- `nic/e1000_drv.rs`, `nic/e1000e_drv.rs` — Intel E1000/E1000e glue — reviewed (adapter fixes in common.rs).
- `nic/hotplug.rs` — PCI poll watchdog/events — reviewed/fixed (lock hold reduced).
- `nic/igc_drv.rs` — I225/I226 glue — reviewed/fixed (DMA reuse, link check).
- `nic/iwlwifi_drv.rs` — AX201 PCI/MMIO glue — reviewed/fixed (MMIO bounds/map validation).
- `nic/net_queue.rs` — shared ring queue — reviewed/fixed (slot/length validation).
- `nic/pcnet_drv.rs` — PCnet-PCI II — reviewed/fixed (LBA/select, PIO, low DMA, locking, no-silent-truncation).
- `nic/rtl8139_drv.rs` — RTL8139 — reviewed/fixed (I/O enable, low DMA, init timeout, RX bounds/recovery, no allocation/truncation).
- `nic/scheme.rs` — `/dev/net` — reviewed; net-silo permission gate retained.
- `nic/switch.rs` — software L2 switch — reviewed/fixed (source validation, remove scoping, filter lock, FDB bounds, token bucket clamp).
- `nic/virtio_net.rs` — VirtIO-net — reviewed/fixed (token matching, length validation, queue checks, allocation-free path).
- `storage/mod.rs` — storage init — reviewed.
- `storage/ahci.rs` — AHCI — reviewed/fixed (BAR, transfer bounds, serialization, async races, user copy, completion timeout).
- `storage/ata_legacy.rs` — legacy ATA PIO — reviewed/fixed (master/slave, LBA28 bounds, alignment, locking).
- `storage/nvme.rs` — NVMe — reviewed/fixed (queue sizing, doorbells, admin QID, PRP bounds, unaligned identify, timeout/poison, serialization).
- `storage/virtio_block.rs` — VirtIO-blk — reviewed/fixed (sector slicing, locking, IRQ token matching, timeout poison, status volatile).
- `storage/volmgr.rs` — read-only review; findings recorded below, not edited.
- `thermal.rs` — EC thermal/fan — reviewed/fixed (invalid temperature guard).
- `timer/mod.rs`, `timer/hpet.rs`, `timer/rtc.rs` — HPET/RTC — reviewed/fixed (32-bit HPET reads, bounded RTC UIP loop, IRQ-safe RTC lock).
- `usb/mod.rs` — USB init — reviewed.
- `usb/class.rs` — device class routing — reviewed.
- `usb/xhci.rs` — xHCI — reviewed/fixed (MMIO offsets, doorbells, ring wrap/OOB, descriptor offsets, input/output contexts, bounds/timeout, volatile accesses).
- `usb/ehci.rs` — EHCI — reviewed/fixed (BAR, memory space, low DMA, bounds/timeout).
- `usb/uhci.rs` — UHCI — reviewed/fixed (I/O space, low DMA, bounds/timeout).
- `usb/hid.rs` — HID boot keyboard/mouse — reviewed/fixed (config parse bounds, DCI/slot fixes, pending queue, IRQ-safe bounded queue).
- `usb/btusb.rs` — Bluetooth HCI transport — reviewed/fixed (descriptor validation, routing reorder, reassembly overflow, config checks).
- `video/mod.rs`, `video/framebuffer.rs`, `video/graphics_adapter.rs`, `video/vasistas_scheme.rs` — reviewed/fixed (geometry, clipping/OOB, backing detach, writable-handle permission/cap race).
- `virtio/mod.rs`, `virtio/common.rs` — reviewed/fixed (free list/chain validation, used ring validation, volatile/DMA ordering, queue setup checks).
- `virtio/console.rs` — reviewed/fixed partial (TX flag/volatile/timeout poison); RX enqueue gap remains unfixed.
- `virtio/gpu.rs` — reviewed/fixed (BAR/map window, notify offset, queue size, DMA ordering, timeout poison, backing size/detach, dirty clipping).
- `virtio/rng.rs` — reviewed/fixed partial (WRITE flag, volatile, token/len, timeout poison); legacy/modern register layout remains unverified.

### ACPI (`workspace/kernel/src/acpi/**`)
- `mod.rs` — RSDP/checksum/root table discovery — reviewed/fixed.
- `sdt.rs`, `rsdt.rs` — SDT/RSDT/XSDT — reviewed/fixed (bounds/checksum via discovery).
- `fadt.rs`, `hpet.rs`, `madt.rs`, `mcfg.rs`, `bgrt.rs`, `waet.rs` — reviewed/fixed (length-safe getters, entry size validation).
- `dmar.rs`, `ivrs.rs` — reviewed; DMAR already defensive, IVRS parser hardened (bounds/length/device entries).
- `slit.rs` — reviewed/fixed (matrix bounds/count validation).

### Components
- `workspace/components/strate-bus/src/main.rs` — probe-mode parser, config read, log formatting, bind handling — reviewed/fixed; host tests added.
- `workspace/components/bt/strate-bt/src/{lib,main,hci,acl,l2cap,att,gatt,adv,dump,realtek,mediatek,wmt}.rs` — reviewed/fixed; host tests added.

## Fixed findings

| Sev | File:line | Finding | Status |
| --- | --- | --- | --- |
| High | `kernel/src/acpi/mod.rs:150-315` | RSDP extended length was checksummed without validation; root RSDT/XSDT signature/checksum and SDT maximum length were unchecked; typed getters could cast undersized tables. Added length caps (`MAX_ACPI_TABLE_LEN`, `MAX_RSDP_LEN`), root signature/checksum checks, checked physical range, and length-checked `get_table` for FADT/HPET/MADT/MCFG/BGRT/WAET/SLIT/IVRS. | Fixed |
| High | `kernel/src/acpi/ivrs.rs:222-470` | IVRS parser trusted block/entry lengths; zero-length blocks caused infinite loops, oversized/unknown blocks read out of bounds, 4-byte entries read 4 extra data bytes, and IVHD/IVMD struct offsets were wrong/undersized. Rewrote bounded block/entry walking with safe unaligned field reads and checksum/length validation. | Fixed |
| High | `kernel/src/acpi/slit.rs:50-116` | `Slit::distance`/`locality_distances` trusted `locality_count` and table length, allowing OOB reads and overflow. Added `valid_layout` (count <= 256, checked count² against header length) and safe indexing. | Fixed |
| Medium | `kernel/src/acpi/madt.rs:176-275` | MADT entries were read as full structs without checking `entry_size`; short entries could read past the table. Added per-type minimum size checks and overflow-safe offset arithmetic. | Fixed |
| Medium | `kernel/src/acpi/mcfg.rs:39-130` | Typed getter lacked length check; parser arithmetic could overflow. Switched to `get_table` and checked base/end arithmetic. | Fixed |
| High | `kernel/src/hardware/virtio/common.rs:283-520,665-710` | Virtqueue trusted descriptor/used-ring indices and free-list state: device-supplied used id could index/free OOB, cycles could spin, double frees could overfill; `setup_queue` programmed mismatched sizes/truncated PFNs; register offsets could overflow. Added bounds/cycle/double-free checks, volatile descriptor/DMA ordering, used id validation, queue size/max/alignment/PFN checks returning `Result`. | Fixed |
| High | `kernel/src/hardware/storage/virtio_block.rs:276-620,633-790` | Single-sector API transferred full caller slice length (multi-sector/disk overrun), multi-sector API ignored count and could transfer beyond capacity, concurrent requests shared bounce/meta pools/global completion flags, spurious IRQ woke waiters, IRQ path compared no descriptor token, timeouts freed DMA still owned by device, status read non-volatile. Serialized requests, sliced exact sector ranges, matched tokens, added bounded waits/timeout poison, volatile status, fixed flush wait path. | Fixed |
| High | `kernel/src/hardware/nic/virtio_net.rs:117-560` | RX/TX completions were matched FIFO rather than by descriptor token (out-of-order reuse UAF/corruption); RX length unchecked could copy past DMA frame; `setup_queue` unchecked; leaks on publishing failure; no volatile header/DMA ordering. Switched to token-keyed `FixedQueue::remove_first_where`, validated RX length, queue setup, and DMA ordering. | Fixed |
| High | `kernel/src/hardware/storage/ahci.rs:418-1040,1368-1425` | PRDT length >4 MiB truncated, async byte_count cast to u16, `FLUSH CACHE` raced slot 0 (no lock), async ACTIVE published before command ready, IRQ path allocated a Vec / dropped DmaBuffer, raw `rep movsb` bypassed user-copy validation, task waits had no timeout, BAR could be I/O/unaligned, 48-bit identify had no LBA28 fallback. Added serialization, bounds, async ordering/reservation, safe user copy, bounded waits, BAR validation, fallback and chunked multi-sector I/O. | Fixed |
| High | `kernel/src/hardware/storage/nvme.rs:109-180,342-560,705-820,996-1320` | Admin queue size up to 1024 entries zeroed 64 KiB into a 4 KiB frame (kernel memory corruption); admin queue used global incrementing QID (second controller broke doorbells); CQ creation used QID 0; doorbell stride/offset unchecked; identify used unaligned `ptr::read` and unvalidated LBADS shift; PRP list allocation panicked and ignored overflow; concurrent I/O could overwrite live slots; waits had no timeout and freed DMA on timeout; completion entries read non-volatile without command-id validation. Capped queues to fit frames, fixed QIDs/doorbell range, checked PRP/block bounds, serialized I/O, added timeout poison and volatile/id-checked completion handling. | Fixed |
| High | `kernel/src/hardware/storage/ata_legacy.rs:156-430` | Device select ignored slave bit (writes hit master); LBA28 commands used with LBA48 opcodes/truncated high bits and no sector capacity check; unaligned `u16*` reads/writes from arbitrary `u8` buffers; no channel serialization; identify could panic via `unwrap`. Fixed device selection, LBA28 commands/bounds, unaligned PIO, shared bus lock, Result init and post-command error checks. | Fixed |
| High | `kernel/src/hardware/usb/xhci.rs:342-560,706-850,1285-1425` | xHCI trusted firmware `caplength/dboff/rtsoff`, used wrong doorbell array indexing/value, truncated EP0 ring at 64 slots (`tr_ring.add(deq)` OOB after wrap), misparsed USB device descriptor offsets (`vid/pid/max_packet0`), lacked ctrl buffer bounds, allocated input context with wrong ICC size and pointed DCBAA at input context, and did not set Add/Drop context flags. Validated MMIO windows/offsets, fixed doorbell writes, ring LINK/cycle wrap, descriptor offsets, ctrl bounds, separated output/input contexts and set ICC flags/route string 0. | Fixed |
| High | `kernel/src/hardware/usb/hid.rs:326-470,514-555` | HID configuration parsing could read past the 256-byte buffer when `wTotalLength > 256`; `set_protocol` passed `port` instead of `slot_id`; endpoint numeric number was used where xHCI requires DCI; IRQ event `Vec` could allocate/unbounded. Clamped parse length, validated descriptor, fixed slot/DCI usage, queued devices during early xHCI enumeration, preallocated/bounded event queues. | Fixed |
| High | `kernel/src/hardware/usb/btusb.rs:434-560,752-1125` | Invalid endpoints were accepted; BT routing state was published after arming IRQ endpoints (first events dropped); bounded reassembly silently truncated forever and could wedge RX on oversize/incomplete packet; truncated TX buffer dropped queued packet; config header unchecked. Added endpoint filtering, publish-before-arm ordering, reset-on-overflow, queue-preserving truncation, descriptor validation. | Fixed |
| High | `kernel/src/hardware/usb/ehci.rs:140-420` | EHCI used only BAR memory check missing, never enabled PCI memory space, truncated all DMA addresses to 32 bits without requiring low memory, and returned Ok(0) on control-transfer timeout. Added BAR/map validation, memory-space enable, low-frame allocator (8 retries), bounds and timeout errors. | Fixed |
| High | `kernel/src/hardware/usb/uhci.rs:142-450` | UHCI never enabled PCI I/O space, truncated DMA addresses to 32 bits, and returned Ok on control timeout. Added I/O-space enable, low-frame allocator, bounds and timeout errors. | Fixed |
| Medium | `kernel/src/hardware/nic/pcnet_drv.rs:58-560` | I/O space was not enabled before probing; frames above 4 GiB were truncated in 32-bit descriptors; RX/TX could race; RX silently truncated frames to caller buffer; allocation panic in init; RX error frames delivered. Enabled I/O, low DMA allocation, per-device operation lock, no-allocation RX with BufferTooSmall propagation, error-frame filtering, Result init with IDON polling. | Fixed |
| Medium | `kernel/src/hardware/nic/rtl8139_drv.rs:68-380` | I/O space not enabled; 32-bit DMA truncation; RX stuck on bad/error entries; RX silently truncated; reset timeout ignored. Enabled I/O, low DMA allocation/range check, bounded reset, recovery advancement, no-allocation RX with BufferTooSmall, bounds checks. | Fixed |
| Medium | `kernel/src/hardware/nic/switch.rs:153-330` | Unknown/spoofed PortIds could bypass VLAN/FDB and remove ports from another portset; filters ran under chain lock; FDB unbounded and learned multicast sources; TokenBucket cast could truncate. Validated source port/portset, cloned filter snapshot, bounded FDB, ignored multicast/zero MAC, checked remove ID, clamped token math. | Fixed |
| Medium | `kernel/src/hardware/nic/hotplug.rs:114-165` | PCI poll held global inventory SpinLock across O(n²) scans, event pushes and IOMMU detach (which can lock/unmap). Reduced critical section to diff calculation, then published/revoked after drop. | Fixed |
| Medium | `kernel/src/hardware/nic/data_plane.rs:194-300` | RX/TX frame lengths from shared descriptors were not bounded by `NET_FRAME_SIZE`; invalid slots could release bitmap entries. Validated slot and length before copy/release. | Fixed |
| Medium | `kernel/src/hardware/nic/common.rs:59-250`, `igc_drv.rs:50-130` | `KernelDma::alloc_dma` could overflow/allocate zero pages; E1000 probe mapped unchecked BAR; adapters rebuilt `KernelDma`/domain lookup on every poll; IGC did not check link. Added checked allocation, BAR/map validation, cached DMA handle, link check. | Fixed |
| Medium | `kernel/src/hardware/nic/iwlwifi_drv.rs:90-260` | PciBus MMIO offset arithmetic unbounded; BAR alignment/mapping unchecked. Bounded MMIO window and validated/mapped BAR. | Fixed |
| High | `kernel/src/hardware/iommu.rs:523-560,838-1315` | Teardown/release left stale `Arc<Domain>` able to program the backend after ID reuse; reset raced concurrent maps and cleared mappings inserted during reset; teardown held registry lock across backend reset; reserved-region set stored invalid inverted ranges; owner queries took domain locks under registry lock; explicit `map_kind` allowed misaligned phys for superpages. Added dead/resetting states, ordered teardown, safe reset drain, filtered reserved regions, lock-order fixes, leaf-size phys check. | Fixed |
| High | `kernel/src/hardware/virtio/gpu.rs:342-420,719-1010,1144-1280` | GPU trusted BAR/notify offsets (could write outside BAR), allowed non-power-of-two queue sizes, used non-volatile ring accesses without fences, accepted external backing smaller than scanout, left dangling external backing on framebuffer replacement, unclamped dirty rects, and timeout reused possibly live descriptors. Validated BAR/map/notify window, rounded queue size, volatile+fence DMA, size/geometry checks, added detach, clipping, queue poisoning. | Fixed |
| High | `kernel/src/hardware/video/vasistas_scheme.rs:229-455` | Write on a read-only screen handle was permitted; MAX_HANDLES check/insert was racy and writable open could leak ownership on failed insert. Enforced writable flag, atomic recheck under write lock with ownership rollback. | Fixed |
| Medium | `kernel/src/hardware/video/framebuffer.rs:294-450,610-720` | Boot geometry accepted stride smaller than row width (OOB per-row drawing); VirtIO backing replacement freed memory while GPU still referenced it; sizing multiplication unchecked. Added stride/row/size validation, GPU detach before free, checked backing size. | Fixed |
| Medium | `kernel/src/hardware/video/graphics_adapter.rs:121-235,509-620` | `HeapScreen` size multiplication overflowed and allowed huge surface allocations; `update_plane` clipped only to screen not framebuffer (OOB copy); diagnostic read could read 4 bytes for a 3-byte row. Checked size/cap, clipped to both bounds and validated stride, guarded diagnostic read. | Fixed |
| Medium | `kernel/src/hardware/virtio/gpu.rs` + `common.rs` rng/console | RNG requested descriptor as NEXT instead of WRITE; RNG/console ring accesses non-volatile, no token validation, timeout recycled descriptors still owned by device. Fixed flags/volatile/token/timeout poison for RNG and console TX. | Fixed (partial) |
| Medium | `kernel/src/hardware/timer/hpet.rs:74-245` | 32-bit HPET main counter was read as 64 bits and compared with wrapping u64 arithmetic (garbage upper dword / 32-bit wrap wrong). Added width-aware reads and 32-bit wrapping delta. | Fixed |
| Medium | `kernel/src/hardware/timer/rtc.rs:259-315` | RTC update-in-progress loops could spin forever; `RTC_DRIVER` was a non-IRQ-safe `spin::Mutex` touched from IRQ8 handler (same-CPU deadlock). Bounded UIP waits/attempts and switched to IRQ-safe kernel `SpinLock`. | Fixed |
| Medium | `kernel/src/hardware/thermal.rs:143-175` | Failed EC temperature read yielded 0 °C and `poll()` disabled the fan as "cold" (thermal risk). Only runs auto fan control on plausible 1..129 °C readings. | Fixed |
| Medium | `kernel/src/hardware/amdgpu/mod.rs:124-175` | BAR0 accepted I/O/unmapped/truncated addresses and MMIO was touched without memory-space enable or identity mapping validation. Validated memory BAR/alignment, enabled memory space, mapped/checked window. | Fixed |
| Medium | `kernel/src/hardware/nic/rtl8139_drv.rs`/`pcnet_drv.rs` | RX copied into per-packet `Vec` on hot path and silently truncated frames. Replaced with allocation-free read and `BufferTooSmall`. | Fixed |
| Medium | `workspace/components/bt/strate-bt/src/{gatt,dump,lib,acl,mediatek,realtek,wmt,main}.rs` | GATT read failed for values >32 bytes (tmp 32 buffer); failed HELLO emit marked HELLO sent; advertising re-arm flag cleared before output buffer validation; ACL fragments with huge MTU could truncate 16-bit length; parse/fragment arithmetic unchecked; HCI Command Status accepted short/invalid event; ACL handle/connection unchecked; Session disconnect events unchecked handle/status. Fixed all with regression tests. | Fixed |
| Medium | `workspace/components/strate-bus/src/main.rs:77-190` | Probe-count formatter could overflow 64-byte buffer at max u32 counts; config read unbounded; `/bus` bind failure silently ignored. Enlarged buffer, capped config read, logged bind failure; host tests added. | Fixed |

## Unfixed / residual findings (read-only or out-of-scope)

| Sev | File:line | Finding | Status |
| --- | --- | --- | --- |
| Medium | `kernel/src/hardware/storage/volmgr.rs:233-254` (read-only) | `PvSpace::release` only detects an existing run when `index` equals its start, so double-releasing an index inside a free run corrupts `runs`/`free`; `free += 1` then can exceed `total`. | Unfixed (owned by another worker) |
| Medium | `kernel/src/hardware/storage/volmgr.rs:364-413` (read-only) | `create_lv` allocates physical extents before checking `next_lv` overflow and does not roll them back on that error; `snapshot_lv`/`commit_extent` use unchecked `u32` ref increments. | Unfixed (owned by another worker) |
| Low | `kernel/src/hardware/storage/volmgr.rs:543-607` (read-only) | `migrate_pv` prechecks free space, but allocation errors mid-loop would leave partially allocated destination extents; snapshots keep dangling `origin` IDs after `delete_lv`. | Unfixed (owned by another worker) |
| High | `kernel/src/hardware/virtio/console.rs:130-380` | RX virtqueue never gets receive descriptors posted; `read()` only polls the used ring. Driver also mixes legacy/modern MMIO register offsets and is not invoked by `hardware::init()`. | Unfixed (unused functional gap) |
| Medium | `kernel/src/hardware/virtio/rng.rs:150-300` | MMIO/legacy register layout is inconsistent (features at 0x0/0x4, queue PFN at 0x10, notify offset at 0x20) and modern VERSION_1 negotiation is unverified; data path hardened only. Not invoked by `hardware::init()`. | Unfixed (unused/unverified) |
| Medium | `kernel/src/dma/mapper.rs:54-62` (out of scope) | `DmaMapper::translate` silently returns physical address if IOMMU `map_auto` fails; with translation active this is fail-open and callers cannot observe failure. `KernelDma::map` similarly yields `device_addr=phys`. | Unfixed (out of scope) |
| Medium | `kernel/src/hardware/iommu.rs:904-980` | Hardware `unmap_domain` success is required before software removal; if backend fails midway through a multi-mapping unmap, some hardware entries may be removed while software still tracks all keys. Backend is arch-specific (out of scope) and unverified on hardware. | Unfixed residual |
| Medium | `kernel/src/hardware/storage/ahci.rs:1220-1300` | AHCI IRQ vector is registered after controller init/global IE enabled; a fast boot IRQ could arrive before IDT registration. Async pending overflow drops a `DmaBuffer` in IRQ context (potential lock in interrupt). | Unfixed residual |
| Medium | `kernel/src/hardware/storage/nvme.rs:490-560,1280-1320` | Multiple NVMe controllers share one global vector/`handle_interrupt()` dispatch to first controller only; admin commands poll synchronously while holding `admin_queue` spinlock; identified namespace capacity is not cross-checked in public `read_blocks` when namespace metadata absent. | Unfixed residual |
| Medium | `kernel/src/hardware/storage/ata_legacy.rs` | Legacy PIO driver intentionally capped to LBA28 (128 GiB) after command fix; LBA48 extension not implemented. | Unfixed residual |
| Medium | `kernel/src/hardware/usb/ehci.rs`, `uhci.rs` | EHCI/UHCI still use direct `ptr` writes for many DMA descriptors (compiler ordering less strict than volatile) and only hand HID off (no bulk/ISO); frames allocated with `PhysFrame` (Copy/no Drop) leak on failed init/enumeration paths. | Unfixed residual |
| Medium | `kernel/src/hardware/usb/xhci.rs:1285-1425` | Sync `ctrl_transfer` waits for EP0 events by polling `wait_for_event` and discards non-EP0 transfer events during vendor control transfers; long-lived BT/HID driver uses separate locking. Input context now spec-shaped but only compile-verified, not hardware-tested. | Unfixed residual |
| Low | `kernel/src/hardware/usb/hid.rs:120-260` | `read_event()` uses `Vec::remove(0)` (O(n)); boot protocol only (no report descriptor parsing). | Unfixed low |
| Low | `kernel/src/hardware/usb/btusb.rs:1125-1200` | Single Bluetooth controller/device only; `wait_tx_idle` sleeps in 1-tick steps; interrupt/bulk interval conversion and SCO not implemented. | Unfixed low |
| Medium | `kernel/src/hardware/video/framebuffer.rs:213-268` | Seqlock snapshot still performs non-atomic `UnsafeCell` reads concurrent with writer (technically a Rust data race though torn reads are rejected by sequence check); full soundness needs atomics or RCU-style copy. | Unfixed residual |
| Low | `kernel/src/hardware/timer/rtc.rs:315-380` | CMOS date/time ranges are not validated (invalid BCD values pass through); RTC update loop now bounded and returns a possibly inconsistent sample on timeout. | Unfixed low |
| Low | `kernel/src/hardware/thermal.rs:40-180` | EC fan register bit polarity comments conflict with code (`fan_enabled` active-low vs comment enable bit); hardware-specific semantics need datasheet validation. | Unfixed residual |
| Low | `kernel/src/hardware/amdgpu/mod.rs:205-250` | CRTC register write sequence is minimal/magic and `present_region` is a no-op; VRAM size heuristic only; framebuffer lifetime intentionally leaked. | Unfixed residual |
| Low | `kernel/src/hardware/nic/mod.rs:120-230` | Single NIC IRQ/global link cache and `poll_all`/data-plane polling design remain; multi-NIC dispatch is still TODO. | Unfixed residual |
| Low | `kernel/src/hardware/nic/net_queue.rs:265-330` | `try_map` owner reclaim/`mapped` transition is not fully serialized against concurrent `try_map`/task-exit races. | Unfixed low |
| Low | `workspace/components/bt/strate-bt/src/main.rs:380-520` | WMT command retry loop can take tens of seconds per fragment if control-IN never answers; config/initfs `read_file` has no permanent-EAGAIN timeout; ATT responses are not clamped to negotiated ATT MTU. | Unfixed residual |
| Low | `workspace/components/strate-bus/src/main.rs` | Silo TOML parser is intentionally minimal (no multiline values/comments after values); `/bus` bind failure only logged. | Unfixed low |
| Info | QEMU/UEFI runtime hardware tests | No QEMU/UEFI boot/runtime test was run in this environment; all hardware-driver fixes are compile-verified only except host mirror tests listed below. | Not run |

## Tests / checks (all commands from repo root unless noted)

| Command | Exit | Result |
| --- | --- | --- |
| `cargo test --manifest-path workspace/components/bt/strate-bt/Cargo.toml` | 0 | 78 passed, 0 failed (includes new long-GATT, HELLO retry, advertising re-arm, ACL-handle, MTU-cap, overflow tests) |
| `cargo test --manifest-path workspace/components/strate-bus/Cargo.toml` | 0 | 3 passed, 0 failed (new parser/log formatter tests; crate made test-target buildable via `cfg_attr(not(test), ...)`) |
| `cargo test --manifest-path workspace/kernel-lock-tests/Cargo.toml` | 0 | 4 passed, 0 failed |
| `cd workspace/kernel-l2-tests && cargo test --test acpi_tables --test kernel_volmgr --test framebuffer_gpu --test framebuffer_generic --test boot_graphics --test hardware_switch` | 0 | acpi_tables 5, kernel_volmgr 20, framebuffer_gpu 70, framebuffer_generic 72, boot_graphics 10, hardware_switch 4 passed |
| `cargo check --manifest-path workspace/kernel/Cargo.toml --target x86_64-unknown-none` | 0 | kernel compiles (warnings pre-existing) |
| `cd workspace/kernel-l2-tests && cargo test` | 101 | **Pre-existing unrelated failures:** `tests/profiling.rs` references missing `crate::arch::xshim`; `tests/kernel_rwlock.rs` imports `sync::RwLock` and `arch` flag-tracking symbols absent from the mirror crate. Not touched by this branch. |
| QEMU / UEFI runtime boot | not run | Not available/cheap in this environment. |

## Notes on test additions
- `workspace/kernel-l2-tests/tests/acpi_tables.rs` + `tests/acpi/mod.rs`: verbatim IVRS/SLIT/MADT parsers against malformed/fixture tables.
- `workspace/kernel-l2-tests/tests/hardware_switch.rs`: verbatim software switch source/portset/FDB/token-bucket tests.
- `workspace/components/bt/strate-bt` inline tests extended for all protocol fixes.
- `workspace/components/strate-bus` host unit tests added by gating no_std/no_main/allocator/panic handlers to `not(test)`.
