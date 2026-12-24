# Performance & Security Review — Memory, Allocators, DMA, Page Tables

Branch: `review/perf-sec-memory` (worktree `/home/etc/src/strat9-os/wt-memory`)

Scope reviewed: `workspace/kernel/src/memory/**`, `workspace/kernel/src/dma/**`,
`workspace/libs/slab-core/**`, `workspace/components/alloc-freelist/**`,
`workspace/kernel/src/arch/x86_64/tlb.rs`, `workspace/kernel/src/arch/riscv64/paging.rs`.

## Module checklist

| Module / file | Reviewed | Notes |
|---|---|---|
| `kernel/src/memory/mod.rs` | yes | HHDM helpers, ownership/mapping wrappers, contiguous telemetry, block release |
| `kernel/src/memory/buddy.rs` | yes | free validation, protected-range hot path, alignment overflow, compaction/caches |
| `kernel/src/memory/zone.rs` | yes | bitmap/list indexing bounds, zone accounting/fragmentation walks |
| `kernel/src/memory/frame.rs` | yes | MetaSlot atomics/refcount, poison guard, range iterator, metadata bounds |
| `kernel/src/memory/boot_alloc.rs` | yes | protected-range seqlock, align overflow, allocation loop overflow |
| `kernel/src/memory/heap.rs` | yes | slab/vmalloc classification, null dealloc hardening |
| `kernel/src/memory/paging.rs` | yes | kernel-side HHDM mapping, trampoline W^X, kpt lock |
| `kernel/src/memory/address_space.rs` | yes | map/unmap/protect/mlock/clone_cow/drop, COW + TLB ordering |
| `kernel/src/memory/ownership.rs` | yes | refcount lifetime, duplicate mapping refs, lookup fast path, overflow |
| `kernel/src/memory/cow.rs` | yes | atomic flag updates, refcount helpers |
| `kernel/src/memory/mapping_index.rs` | yes | capability reverse map; no defect found |
| `kernel/src/memory/region_cap.rs` | yes | export/retain/map/release lifetime, races, rollback, flags |
| `kernel/src/memory/vmalloc.rs` | yes | map failure rollback, vfree unmap failure, TLB ordering |
| `kernel/src/memory/userslice.rs` | yes | user VA bound, canonical range, riscv walk, pre-allocation validation |
| `kernel/src/memory/typed_mem.rs` | yes | registry/order math reviewed; low-risk unused feature |
| `kernel/src/memory/block.rs`, `block_meta.rs`, `physical_access.rs` | yes | bounds/masking reviewed; no high/medium defect found |
| `kernel/src/dma/buffer.rs`, `bounce.rs`, `mapper.rs`, `direction.rs`, `mod.rs` | yes | size/order overflow, IOMMU teardown/failure handling |
| `kernel/src/arch/x86_64/tlb.rs` | yes | queue collapse promotion, unaligned range page counting |
| `kernel/src/arch/riscv64/paging.rs` | yes | root/canonical validation, flags propagation, clone rollback/leak |
| `libs/slab-core/src/lib.rs` | yes | poison/canary, double-free, canary repair, null free-list guard |
| `components/alloc-freelist/src/lib.rs` | yes | alignment overflow, double-free/overlap guard, brk overflow |

## Findings (severity — location — status)

### High / critical (fixed)

1. **Capability reference deduplication broke block lifetime for shared mappings.** `OwnershipTable::ensure_ref` rejected a duplicate `CapId`, so mappings reusing an export/mapping cap (shared rings, exported regions across address spaces) held only one ref; unmapping one mapping or releasing an export could free the physical block while other PTEs still referenced it. Fixed in `kernel/src/memory/ownership.rs:176` (one reference per call; `remove_ref` removes one occurrence) and balanced rollback paths in `region_cap.rs`/`address_space.rs`.
2. **Frames recycled before TLB shootdown.** `unmap_range_unlocked`, `unmap_region`, `PendingRegionMap::drop`, `map_region` rollback, and `map_shared_handles_with_cap_ids_charged` unregistered ownership (freeing frames) before shooting down stale translations. Fixed with unmap-PTE -> shootdown -> release ordering, plus orphan mapping PTE unmapping in `address_space.rs:1869,2015,2243,2338`.
3. **`MemoryRegionRegistry::map_region` released the registry lock before mapping**, racing `release_handle` (revoked exports could be remapped / freed mid-map); `export_region` also raced unmap mutations. Fixed by holding registry lock across pin+map (`region_cap.rs:257`) and taking `USER_COPY_LOCK` in `export_region` (`region_cap.rs:137`).
4. **vmalloc map-failure rollback returned the VA range and freed frames without TLB shootdown** (`vmalloc.rs:865-905`). Fixed: shoot down partially mapped range before reinserting free node/freeing frames; `vfree` now keeps the node/frames live if an unmap fails (no UAF, retryable leak-safe path).
5. **User virtual address limit was `u64::MAX`** (`userslice.rs:114`), allowing non-canonical addresses and mappings into the shared kernel high half via address_space paths. Fixed per-architecture canonical low-half exclusive limit (`x86_64`, `riscv64` Sv39).
6. **TLB queue-full collapse dropped invalidations**: multiple `SinglePage` ops collapsed into one `SinglePage` at `vaddr_start=min`, clearing only the first page (`tlb.rs:113`). Fixed by promoting collapsed single-page ops to `Range`. Also fixed unaligned range page undercount in `local_range`/`shootdown_range`/receiver (`tlb.rs:267`).
7. **`protect_range` cleared COW/export-shared semantics and could make shared private pages writable**, enabling cross-process corruption; errors also returned without shootdown (`address_space.rs:1688`). Fixed: re-install read-only+COW when block has >1 user ref and is not export-shared; TLB shootdown runs on success and error paths.
8. **Kernel heap classification panic for valid layouts** (`size<=2040` with alignment not served by the slab class, e.g. `size=1024, align=1024`, hit `expect("slab alloc for unservable layout")`) (`heap.rs:90`). Fixed by routing any layout `class_index_for_layout` cannot serve to vmalloc (with 4K alignment rejection).
9. **Buddy free lacked release-mode order/alignment validation** (`buddy.rs:2461,2563`): invalid order could shift-overflow and misaligned blocks could corrupt coalescing/list invariants. Fixed `validate_free_request` for public and trait free paths.
10. **Slab poison did not distinguish freed blocks and returned reported canary corruption unrepaired**, so a double free corrupted the free list and a reused block with bad canary panicked at dealloc (`libs/slab-core/src/lib.rs:441,471`). Fixed freed-canary sentinel/dealloc panic and canary repair on reuse.
11. **`alloc-freelist` alignment arithmetic could overflow**, and double/invalid free corrupted the free list (`components/alloc-freelist/src/lib.rs:42,175`). Fixed checked align-up/alloc-size and overlap/double-free rejection; brk `cur + heap_max` checked.

### Medium (fixed)

12. **DMA allocation/free overflow & IOMMU teardown** (`dma/buffer.rs:198,248,277`): `bytes+4095`/`next_power_of_two` could overflow/panic and order > MAX was attempted; `unmap` dropped domain/iova on failure so `Drop` freed frames with a possibly live IOMMU translation. Fixed checked page/order computation and fail-safe Drop (leak pinned frames if unmap fails; retain state on unmap error).
13. **HHDM identity mapping used active CR3 and no KERNEL_PT_LOCK** (`paging.rs:742`), so late driver/ACPI mappings could mutate a user page table instead of the canonical kernel tree and raced vmalloc. Fixed kernel-L4 mapping, lock, and shootdown; `ensure_identity_map` routes through it.
14. **RISC-V page-table validation/propagation** (`arch/riscv64/paging.rs:78,328,414,477`): zero/invalid `page_size` divided by zero, non-canonical VAs aliased PTEs, `set_flags_in_root` did not propagate `PTE_USER` to intermediate levels, and `clone_kernel_mappings` leaked partially copied tables on OOM. Fixed validation, user-bit propagation, and rollback/free helpers (`557-668`).
15. **Boot protected-range seqlock allowed concurrent publish interleaving** and scanned 64 atomics per buddy alloc/free (`boot_alloc.rs:576-690`). Fixed writer lock across publish, `ANY` fast-path, direct overlap helper, saturating `align_up`, and `checked_add` loop continuation.
16. **Frame metadata/range hardening**: `mark_poisoned` lost atomic flag updates (`frame.rs:542`), `dec_ref` could underflow (`frame.rs:637`), poison guard scan could shift/overflow on invalid order (`frame.rs:891`), inclusive frame iterator overflowed at top frame (`frame.rs:995`). Fixed.
17. **`UserSliceRead::read_to_vec` allocated up to 16 MiB before validating mapping** (`userslice.rs:340`), enabling repeated invalid-pointer heap pressure; `check_pages_mapped` on riscv called panicking `Cr3::read()` (`userslice.rs:213`). Fixed pre-validation and riscv root walk.
18. **W^X/NX gaps**: retired AP trampoline could remain writable if `set_trampoline_execution(false)` was called directly (`paging.rs:866`), and LAPIC mapping lacked NX (`address_space.rs:444`). Fixed.
19. **PROT_NONE leaked read access on x86** because `VmaFlags::to_page_flags` kept `USER_ACCESSIBLE|PRESENT` even when read/write/exec were all clear (`address_space.rs:79`). Fixed by dropping `USER_ACCESSIBLE` for all-deny VMAs (Ring-3 faults; PTE remains unmap-able).
20. **Same-process races/rollback**: `mlock_range`/`munlock_range` raced unmap (`address_space.rs:666,719`); `set_owner_pid` raced mapping registration (`address_space.rs:790`); `map_shared` accepted invalid/misaligned/undersized handles and freed before shootdown on rollback (`address_space.rs:1409-1530,2338`); `unmap_region` duplicated incorrect lazy/refcount handling and freed before shootdown (now delegates to two-phase `unmap_range_unlocked`, `address_space.rs:1569`); riscv `new_user` lacked `USER_COPY_LOCK` (`address_space.rs:346`). Fixed.
21. **Ownership lookups were O(n) under a global lock** on the mapping hot path (`ownership.rs:371,379`); changed to BTreeMap range lookup (disjoint ownership invariant) and kept atomicity/overflow checks (`ownership.rs:176,342`).

### Low (fixed / hardened)

22. `vfree` keeps allocation live on unmap failure (`vmalloc.rs:986-1014`).
23. `memory/mod.rs` contiguous telemetry shift hardened (`checked_shl`); `heap.rs:215` rejects null dealloc; `zone.rs` invalid order counts return 0; `frame.rs` range tests added.
24. `region_cap.rs` `map_region` intersects `user_accessible` instead of forcing true (`region_cap.rs:297`); export mark-shared failure now unregisters the current handle; retain rollback no longer decrements export shared marks (`region_cap.rs:106-129,185`).
25. `address_space.rs` new_user/region/map_shared reject address 0 and out-of-range/low-canonical ranges; shared huge handles validated for size/alignment.

### Unfixed / accepted residual risks

- **W^X policy not enforced for RWX VMAs / mprotect**: ELF parser rejects W+X `PT_LOAD`, but `VmaFlags` accepts `writable&&executable`; `sys_mmap`/`sys_mprotect` live outside allowed scope and internal `fork_test` deliberately maps RWX code; executable-stack flag also exists. Enforcing would require syscall/test changes outside scope. Medium residual.
- **`DmaMapper::translate` silently falls back to physical address when IOMMU `map_auto` fails**, and `release` can unmap an unrelated IOVA if that physical address collides; changing requires an API error signature and edits in drivers outside scope (`dma/mapper.rs:54,64`). Medium residual.
- **No DMA cache-maintenance API** (`clean`/`invalidate`/fences); coherent on x86, not guaranteed on non-coherent RISC-V/other devices. Low/medium residual.
- **`DmaBuffer::alloc_constrained` retries 8 allocations** from the free list (likely returns the same too-high frame for strict constraints) instead of a zone-directed constrained allocator (`dma/buffer.rs:120`). Low/medium functional residual.
- **Intermediate page-table frames are not reclaimed on unmap** for kernel/vmalloc/riscv paths (only full user-AS teardown reclaims x86 tables); permanent growth is bounded by address-space teardown but kernel root/vmalloc tables leak on repeated distinct-range use. Low/medium.
- **User frames allocated through `allocate_frame` carry `KernelData` purpose** and huge user pages use raw non-movable contiguous allocations (`address_space.rs:1024,1214`); accounting/zone preference issue, not a direct safety bug. Low.
- **`AddressSpace::new_user` x86 LAPIC map failure only warns and continues** (`address_space.rs:450`); returning an error requires path cleanup; low/medium.
- **`VmaFlags::to_page_flags` cannot enforce read-disable on x86** other than the all-deny PROT_NONE case; write-only/exec-only semantics follow x86 PTE limits. Low.
- **`type_mem` registry release race** and overlapping-range registration not hardened (`typed_mem.rs`); module currently unused. Low.
- **Slab redzone padding**: canary occupies last 4 bytes of the 8-byte tail, leaving 4 bytes of padding where a 1–4 byte overflow is not caught (`slab-core/src/lib.rs`); changing layout would alter class maximum payload/API and tests. Low hardening residual.
- **RISC-V user stack layout**: `kaslr::stack_base()` (0x7fff_f000_0000, outside allowed scope) exceeds Sv39 low half; our low-half user bound rejects it earlier instead of CPU faulting. RISC-V userspace ELF stack bring-up remains a separate issue.
- **Address-space `protect_range` partial failure** can leave earlier PTE/VMA edits applied (TLB is now flushed on error, so no stale translation; no rollback); low.

## Tests / checks (actual commands and exits)

All commands run in `/home/etc/src/strat9-os/wt-memory` unless noted.

1. `cargo test --target x86_64-unknown-linux-gnu --all-targets --all-features -p strat9-slab-core -p alloc-freelist` — **exit 0** (alloc-freelist: 8 passed; slab-core: 10 passed).
2. `cargo check --manifest-path workspace/kernel/Cargo.toml --target x86_64-unknown-none` — **exit 0** (pre-existing warnings only).
3. `cargo check --manifest-path workspace/kernel/Cargo.toml --target x86_64-unknown-none --features max-tests` — **exit 0**.
4. `cd workspace/kernel-l2-tests && cargo test --test buddy_allocator --test buddy_allocator_exhaustive --test boot_memory --test kernel_meminfo` — **exit 101, baseline blocker**: fails compiling unmodified dependency `workspace/components/syscall/src/lib.rs` (`cannot find function syscall1/syscall2/...` — raw syscall functions were dropped on main merge; out of allowed scope). No memory/allocator test failure reached.
5. Focused L2 memory verification in an isolated `/tmp/opencode/l2test` harness (copy of `kernel-l2-tests/.cargo`, `build.rs`, `src`, `tests` with only the unused `strat9-syscall` dependency removed and path crates copied standalone; kernel sources remain pointed at this worktree): `cargo test --target x86_64-unknown-linux-gnu --test buddy_allocator --test buddy_allocator_exhaustive --test boot_memory --test kernel_meminfo` — **exit 0**:
   - `boot_memory.rs`: 23 passed
   - `buddy_allocator.rs`: 6 passed
   - `buddy_allocator_exhaustive.rs`: 105 passed, 9 ignored
   - `kernel_meminfo.rs`: 5 passed
   - `cargo test --lib` in same harness: **exit 0**, 45 passed (includes new `memory::buddy`, `memory::boot_alloc`, `memory::frame` regression tests).
6. RISC-V compile check (extra): `cd workspace/kernel && cargo check -Zjson-target-spec -Z build-std=core,alloc,compiler_builtins -Z build-std-features=compiler-builtins-mem --target ../../targets/riscv64-strat9.json` — **exit 0** (pre-existing warnings only).

## Regression tests added

- `workspace/libs/slab-core/src/lib.rs`: canary repair on reuse + `should_panic` poison double-free rejection.
- `workspace/components/alloc-freelist/tests/allocator.rs`: impossible over-alignment returns null without overflow; double-free is ignored without aliasing.
- `workspace/kernel/src/memory/buddy.rs`: free order/alignment validation tests.
- `workspace/kernel/src/memory/frame.rs`: inclusive range visits end once and stops at top frame.
- `workspace/kernel/src/memory/boot_alloc.rs`: saturating align_up, disjoint page allocation, protected-range overlap fast path/clear.
- `workspace/kernel/src/memory/userslice.rs`: high/kernel address rejection test added to existing range validation suite.
