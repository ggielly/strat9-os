# Performance & Security Review — VFS, Filesystems & Volume Manager

Branch: `review/perf-sec-fs`
Worktree: `src/strat9-os/wt-fs`
Date: 2026-12-24 (review baseline `cd1f63c9`)
Scope: `workspace/kernel/src/vfs/**`,
`workspace/kernel/src/hardware/storage/volmgr.rs`,
`workspace/components/strate-fs-abstraction/**`,
`workspace/components/strate-fs-ext4/**`,
`workspace/components/strate-fs-ramfs/**`,
`workspace/components/strate-fs-xfs/**` (including `xfs-rs/`).
Tests added under `workspace/kernel-l2-tests/tests/`. `Cargo.lock` untouched.

## Module checklist

| Module | Reviewed | Outcome |
|---|---|---|
| `kernel/vfs/mod.rs` | path resolution, open/at, fd ops, syscall handlers, access(), getdents, pipe/dup2, CHUNK_WRITE path | Fixed fd double-close edge, write lock re-entry deadlock, access class precedence, pread/pwrite/getdents overflow, unlink-of-directory, fchdir directory check, device-frame bounds; residual path/offset concurrency noted below |
| `kernel/vfs/fd.rs` | table growth, dup/dup2/F_DUPFD, CLOEXEC, fork clone, removal | Fixed unbounded resize/OOM; capped `MAX_FDS`, fallible grow/insert, give-back-for-drop-outside-lock; tests added |
| `kernel/vfs/file.rs` | OpenFile offsets, pread/pwrite, seek, lseek, size cache, Drop | Fixed lseek overflow/negative arithmetic; size error propagation; shared-offset race documented |
| `kernel/vfs/mount.rs` | mount/unmount/owner, longest-prefix resolve, namespaces | Fixed lexical `..`/duplicate-slash bypass and mount-prefix canonicalization; tests added |
| `kernel/vfs/scheme.rs` | Scheme trait, IpcScheme, KernelScheme, IPC framing, bulk paths | Fixed read/write offset overflow, short-reply payload guard, KernelScheme offset bounds |
| `kernel/vfs/bulk.rs` | bulk ring allocation/mapping/copy/drop | Fixed ring-registry leak on VMA/map failure |
| `kernel/vfs/pipe.rs` | pipe ring, blocking/nonblocking read/write, close refs, PipeScheme | Fixed partial-write spin after peer close, unknown-handle `set_flags`, added active-pipe cap; tests added |
| `kernel/vfs/pty_scheme.rs` | PTY pair refcounts, master/slave open/close, root listing | Fixed boolean slave refcount, root read ignoring offset; test added |
| `kernel/vfs/procfs.rs` | proc entries, self symlink/dir, process metadata, read/stat/readdir | Fixed `/proc/self` type (directory), offset bounds; PID visibility residual |
| `kernel/vfs/threads_scheme.rs` | thread control files, create/join/exit/current/kill | Fixed partial binary reads, join re-reap/offset handling, saturating string bounds |
| `kernel/vfs/ipcfs.rs` | `/ipc` shm/sem/ring control paths, map/unmap lifecycle | Fixed blocking `sem.wait`/address-space mapping under registry spinlock, admin gating for existing shm/sem ids, offset/overflow bounds |
| `kernel/vfs/blkdev_scheme.rs` | `/dev` files, block I/O helpers, async I/O, random devices | Fixed predictable/non-crypto PRNG + ignored virtio-rng error, `sector_write` dead bulk path (performed 512-byte RMW per sector), overflow/out-of-range async bounds, async OOM allocation; tests compile, device runtime not host-tested |
| `kernel/vfs/ramfs_scheme.rs` | in-memory inodes, permissions/sticky, create/open/read/write/truncate/link/unlink/rename | Fixed open-without-CREATE truncate, O_DIRECTORY/write-on-dir checks, duplicate mkdir EEXIST, aggregate 64 MiB payload and 8192 inode caps, truncate/symlink/unlink accounting; test added via L2 harness |
| `kernel/vfs/vmm_scheme.rs` | `/dev/vmm` capability-gated diagnostics/control | Reviewed capability checks and snapshot bounds; residual lock-hold across engine calls |
| `kernel/vfs/vmm_net_scheme.rs` | `/dev/vmm-net` frame relay | Added `/dev/vmm-net` world capability/admin authorization, read offset handling; graph test free |
| `kernel/vfs/{console,log,input,bt}_scheme.rs` | console, log ring, input claim/rings, Bluetooth HCI transport | Reviewed bounds/claims/output paths; no new high/medium issue found; residual notes below |
| `kernel/vfs/{meminfo,scheme_router}.rs` | meminfo formatting, router registry/mount | Reviewed; no high/medium issue found |
| `kernel/vfs/procfs.rs`, `vmm*` etc. | all new sticky temp `/tmp`, caller-aware ramfs changes, robust read helpers | Reviewed; fixes above preserve ABI and new behaviour |
| `kernel/hardware/storage/volmgr.rs` | PV/LV extents, mirror, snapshots, CoW, migrate/remove, free-space runs | Fixed PvSpace double-release inside an existing run, LV id overflow leak, extent-count allocation OOM, snapshot refcount overflow; tests added |
| `components/strate-fs-abstraction/src/*` | safe math, error mapping, capabilities, types, Unicode, VFS traits | Fixed FILETIME conversion overflow/panic and std SystemTime overflow; tests updated; Unicode u16 truncation residual (low) |
| `components/strate-fs-ext4/src/*` | ext4 strate IPC, block cache, volume adapter, superblock validation | Added superblock geometry validation before `Ext4::open`; fixed EXCL/WRITE/TRUNCATE, offset i64 conversion, readdir session/bounds, unlink root, create mode, bootstrap rebind, read/write short counts, cache bounds; dependency parser residual |
| `components/strate-fs-ramfs/src/*` | `RamFileSystem` and IPC server | Fixed directory-rename self-deadlock/source-loss, type-mismatch replacement, concurrent budget race, inode/name caps, server EXCL/truncate/write/dir flags, session overflow, readdir bounds; tests added |
| `components/strate-fs-xfs/src/lib.rs` + `xfs-rs/src/*` | superblock, inode, extent, directory, B-tree, free-space, journal, allocation, wrapper | Fixed metadata shift/div-zero/overflow, bounds panics in directory/B-tree/free-space/inode parsers, wrapper arithmetic/read-count checks; tests added; XFS disabled/unbuildable in workspace manifest |

## Findings

### Fixed

| Severity | Finding | Location | Fix |
|---|---|---|---|
| High | `sys_write` CHUNK_WRITE device path held FD table spinlock via `if let` temporary while re-entering `write()`/fd lookup (deadlock) | `workspace/kernel/src/vfs/mod.rs:847-877` | Snapshot the `Arc<OpenFile>` under lock, copy/write through the handle after lock release |
| High | `dup2`/`F_DUPFD` with attacker-controlled target fd resized `Vec` to `u32::MAX` entries (kernel OOM/abort); insert path also dropped scheme handles under table lock on failure | `workspace/kernel/src/vfs/fd.rs:35,112,171,288,317,344` | `MAX_FDS=4096`, checked/fallible resize, `try_insert*` and give-back API; drop/close outside lock; tests in `kernel_vfs_fd` |
| High | `mount::resolve` matched raw prefixes before canonicalizing `..`, letting `"/dev/../etc"` select `/dev` scheme; mount prefixes could be non-canonical | `workspace/kernel/src/vfs/mount.rs:64,108,188` | Canonicalize path/prefix (`.`, `..`, `//`), tests in `kernel_vfs_mount` |
| High | Kernel ramfs had per-file 1 GiB cap only, no aggregate payload/inode budget (`/tmp` writable by users could exhaust kernel heap) | `workspace/kernel/src/vfs/ramfs_scheme.rs:69-72,152,569,678,749,824` | 64 MiB payload and 8192 inode bounds, accounting across write/truncate/symlink/unlink/rename; L2 tests |
| High | Component ramfs directory rename deadlocked: held moved directory's `Mutex` then `directory_contains_inode` re-locked same node; failed second cycle check removed source before returning error | `workspace/components/strate-fs-ramfs/src/lib.rs:783,818,868` | Drop node lock before traversal; re-check before mutation; reject dir/file replacement mismatch; tests added |
| High | `/dev/random` and `/dev/urandom` used fixed-seed xorshift fallback and ignored `read_entropy` failure (zero/stale output); `/dev/random` non-crypto | `workspace/kernel/src/vfs/blkdev_scheme.rs:81` | Use kernel ChaCha20 entropy DRBG via `entropy::fill_random`; remove xorshift |
| High | `/ipc` `write("map"/"wait")` executed blocking semaphore wait and address-space mapping while holding `IpcControlScheme::handles` spinlock; existing `shm/<id>`/`sem/<id>` opens bypassed capability checks | `workspace/kernel/src/vfs/ipcfs.rs:144-157,220-337` | Snapshot kind, release registry lock before wait/map/unmap, re-check/install mapping atomically; require silo admin for existing resource opens |
| High | `/dev/vmm-net` had no capability/authorization checks on world dirs/tx/rx/info (unprivileged frame injection/snoop) | `workspace/kernel/src/vfs/vmm_net_scheme.rs:282,318,372,394,437,475,485,553` | Added world VMM read/write capability checks on open/read/write/stat/size/readdir, mirroring `/dev/vmm`; root admin-gated |
| High | Ext4 startup called `Ext4::open` on unvalidated superblock (third-party parser trusts geometry; divide-by-zero/huge group loops possible) | `workspace/components/strate-fs-ext4/src/lib.rs:64`; `main.rs:1097` | Validate magic, block/inode geometry, block count vs backing volume, group bound before open; 4 tests pass |
| High | XFS superblock `1u32 << block_log` shift with on-disk `block_log` >= 32 panicked/wrapped; zero `inodes_per_block` divided by zero; missing AG/inode geometry validation | `xfs-rs/src/superblock.rs:304-355`, `address.rs:68` | Bound shift, validate inode/group geometry, `inodes_per_block != 0`; superblock tests updated/added |
| High | XFS directory block parser: unchecked `tail_offset`/`tail.count * 8` underflow, unchecked `buffer[offset+8]`, passive slices in V5 headers could panic on malformed disk | `xfs-rs/src/directory.rs:52,337,385,568,629` | Checked arithmetic/bounds, `get_checked` for UUIDs, bounded entry/free walk; tests added |
| High | XFS B-tree/free-space parsers trusted on-disk record counts: slices past buffer, unbounded tree/cycle loops, overlapping V5 header fields | `xfs-rs/src/btree.rs:216,450,547`; `freespace.rs:213,315` | Record-count/buffer validation, depth/leaf/cycle caps, checked offsets, corrected V5 header layout; tests added |
| High | XFS inode parser underflowed `data_fork_size` for small inode sizes, unchecked `data_fork_offset+size`, panicked slicing `data_fork_raw[4..]`/device fork; wrapper unchecked offset/read arithmetic | `xfs-rs/src/inode.rs:521,587`; `strate-fs-xfs/src/lib.rs:66,131,146,285` | Checked/saturating fork sizing, bounds, magic check, wrapper uses validated address helper and read counts; all XFS tests pass in temp harness |
| Medium | `access()` ORed owner/group/other bits instead of selecting one class (owner denied write could pass via other bit) | `workspace/kernel/src/vfs/mod.rs:723-765` | POSIX class precedence + root policy |
| Medium | `sys_unlink` removed empty directories; `sys_pread/pwrite` could overflow offset addition; `getdents` offset+entry_size overflow | `workspace/kernel/src/vfs/mod.rs:941,1187,1359,1394` | Reject directory unlink via syscall, checked offset/entry arithmetic |
| Medium | `sys_fchdir` accepted non-directory fd; `faccessat` dir_fd did not validate directory flag | `workspace/kernel/src/vfs/mod.rs:1120,678` | Check `FileFlags::DIRECTORY` |
| Medium | Pipe write could spin forever when peer closed after a partial write; `PipeScheme::set_flags` inserted flags for unknown ids; pipes had no aggregate memory bound | `workspace/kernel/src/vfs/pipe.rs:190,225,39,317` | Return partial count when peer closes, validate handle, cap 256 active pipes; tests added |
| Medium | PTY refcount booleans cleared slave on first of multiple slaves; root pseudo-file read ignored offset (repeated listing) | `workspace/kernel/src/vfs/pty_scheme.rs:64,145,254,289` | Per-side counters and offset-aware root reader; test added |
| Medium | `/proc/self` opened as regular file despite readdir marking it directory; read bounds unchecked | `workspace/kernel/src/vfs/procfs.rs:66,493` | Return Directory for self, checked UTF8/offset reads |
| Medium | ThreadsScheme partial reads ignored offset and join re-blocks on subsequent read; saturating string serve | `workspace/kernel/src/vfs/threads_scheme.rs:220-290,449` | Cache join status, offset-aware binary/string serving |
| Medium | IpcScheme read/write offset `+=` could wrap near u64::MAX; short reply payload subtraction could underflow; KernelScheme list/dir bounds unchecked; BulkHandle leaked ring on mapping failure | `kernel/src/vfs/scheme.rs:543,789`; `bulk.rs:69` | Checked offset/reply bounds, cleanup `destroy_ring` on failure |
| Medium | Volume manager `PvSpace::release` double-freed when index was inside a coalesced run; `create_lv` LV-id overflow leaked allocated extents; unbounded extent Vec allocation; snapshot refcount overflow | `workspace/kernel/src/hardware/storage/volmgr.rs:236,371,427,631` | Run containment check, pre-check id overflow, `try_reserve_exact`, refcount pre-check; tests added |
| Medium | Ext4 strate ignored O_EXCL, truncated without WRITE, ignored O_TRUNC write bit, ignored create mode, readdir lacked session check/name bounds, offset cast to i64 could wrap, root unlink possible, post-boot bootstrap could rebind alias, volume read/write short counts ignored | `workspace/components/strate-fs-ext4/src/main.rs:310,388,424,475,566,653,1097` | Added EXCL probe, truncate/write check, mode propagation, session+bounds readdir, checked i64 offsets, root reject, reject bootstrap in serve, count checks, superblock preflight |
| Medium | Component ramfs server ignored O_EXCL/truncate write permission/directory-write rejection, session refcount overflow, readdir used_bytes u8 cap, total budget check-then-add race, inode/name length unbounded | `workspace/components/strate-fs-ramfs/src/main.rs:254,347,417,640`; `src/lib.rs:66,185,265` | Flag checks, checked session, safe readdir bounds, CAS budget reservation, inode/name caps; tests added |
| Medium | `VfsTimestamp::to_filetime` panicked in debug/wrapped in release for large `secs`; `from_filetime`/SystemTime conversions overflowed | `workspace/components/strate-fs-abstraction/src/types.rs:135,154` | Saturating checked conversions and tests |
| Low | `lseek` line/`size()` fallback errors; pty/stat helper bounds; Ipcfs `read_static` usize cast; VmmNet info cursor ignored `offset` | `vfs/file.rs:150`; `vfs/ipcfs.rs:206`; `vfs/vmm_net_scheme.rs:390` | Checked i128 lseek, error propagation, offset-based reads |

### Unfixed / residual risk

| Severity | Finding | Location | Status / reason |
|---|---|---|---|
| High (availability) | External `ext4_rs` parser still trusts most on-disk inode/extent/directory/journal metadata internally (e.g. directory scans without entry-length guards, CRC/journal not validated). Wrapper pre-validates superblock only; crafted valid-superblock image can still panic/loop inside dependency | `workspace/components/strate-fs-ext4` + git dep `ext4_rs` | Dependency is external/git pinned; patching it changes dependency/lockfile; reported, not attempted |
| High (data integrity) | Ext4 strate has no journaling/crash-consistent write ordering (direct block-cache bypass writes); crash mid-write can corrupt metadata | `components/strate-fs-ext4/src/main.rs` volume/bcache paths | Architectural; ext4_rs wrapper lacks journal API; unfixed |
| Medium | Component ramfs/ext4 servers do not enforce per-sender uid/gid/mode/sticky permissions on path operations (`open`, `unlink`, `rename`, `chmod`, `utimens`); server is shared over IPC, kernel silo path policy is the only gate. Kernel ramfs does enforce permissions | `components/strate-fs-ramfs/src/main.rs`, `components/strate-fs-ext4/src/main.rs` | `VfsFileSystem` API carries no credentials; adding sender-enforced permissions needs ABI/session credential design |
| Medium | Kernel/component `OpenFile` shared-offset read/write uses atomic load + scheme call + fetch_add; concurrent dup/fork readers/writers can duplicate offsets/lost updates. Atomic lock around blocking scheme call was avoided deliberately | `kernel/src/vfs/file.rs:110-135` | Needs per-description sleepable lock/offset reservation design; documented |
| Medium | `IpcScheme` metadata maps (`open_file_flags`, `open_file_sizes`, `bulk`) keyed only by server `file_id`; multiple opens returning same inode share/overwrite state and first close removes it for others. Also append state in ext4/ramfs servers is keyed `(sender, ino)` and first open's append flag persists | `kernel/src/vfs/scheme.rs:600-660`; ext4/ramfs `open_sessions` | Needs per-open identity/refcount protocol change; unfixed |
| Medium | `open_at`/`fstat_at`/`faccessat` resolve relative to stored `OpenFile::path` string, not directory inode; renaming an open directory makes later `openat` use a stale/new path. Kernel cwd is likewise a string | `kernel/src/vfs/mod.rs:195-300` | Whole VFS namespace stores paths, no path-inode walking/symlink resolution; architectural |
| Medium | `vmm_scheme` holds its `files` spinlock while calling VM engine operations (`read_disk`, console input, pause/resume); possible long lock hold/contention | `kernel/src/vfs/vmm_scheme.rs:931-1030` | Reviewed, not refactored (large engine call surface); low-frequency diagnostic path |
| Medium | Input scheme exclusive claims are global atomic bools (not per-user); any task can claim keyboard/mouse, no capability check beyond silo path policy. `/dev/sda` raw block device similarly relies on silo path grants | `vfs/input_scheme.rs`, `vfs/blkdev_scheme.rs` | Existing device authorization model; policy-level fix |
| Low | Unicode `WideStringBuffer`/`UnicodeString::from_slice` can truncate byte length if constructed with >32767 UTF-16 units; Windows fixed-buffer APIs typically stay below limit | `components/strate-fs-abstraction/src/unicode.rs:51,164` | Low; no caller found exceeding limit; noted |
| Low | Procfs exposes all PIDs' `status`/`cmdline` to any reader; no per-task hidepid check | `kernel/src/vfs/procfs.rs:93-130` | Existing procfs policy; path/silo policy may restrict in sandboxed silos |
| Low | Pipe close/set_flags and fd-table errors use `Again`/`OutOfMemory` (no EMFILE variant in `SyscallError`); errno compatibility note | `kernel/src/vfs/fd.rs`, `pipe.rs` | `SyscallError` enum is outside permitted VFS scope; avoided editing it |
| Low | XFS remains disabled/excluded from workspace; its manifest has broken `fs-abstraction` path/workspace inheritance so `cargo test` in repo cannot parse. Other XFS modules (`ag.rs`, `dir_write.rs`, `inode_alloc.rs`, `journal.rs`) still contain unchecked indexing and fake/minimal write paths; wrapper lookup/read are incomplete placeholders | `components/strate-fs-xfs/**` | Only temp-copy lib tests (31 passed) verified; no production mount path; documented |
| Low | Kernel ramfs still allocates directory `BTreeMap`/inode metadata with infallible allocators (bounded by 8192 inodes but metadata allocation failure can still abort); component ramfs heap uses aborting allocator too | `kernel/src/vfs/ramfs_scheme.rs`, `components/strate-fs-ramfs/src/main.rs` | Global allocator OOM policy; bounds added |
| Low | Ext4 `BlockCache::get` clones a 4 KiB Vec per read; LRU eviction scans map O(128); performance only | `components/strate-fs-ext4/src/main.rs:666` | Not changed to keep minimal; correctness safe |
| Low | XFS `from_filetime`/directory V5 CRC not verified; parser does not validate checksums/features | `xfs-rs/src/superblock.rs`, `directory.rs` | Future hardening; XFS disabled |

## Verification (actual commands / exits)

Run in worktree `review/perf-sec-fs`:

| Check | Command | Exit | Result |
|---|---|---|---|
| Kernel compile | `cargo check --manifest-path workspace/kernel/Cargo.toml --target x86_64-unknown-none` | 0 | 0 errors (pre-existing warnings) |
| Component all-target/all-features | `cargo test --target x86_64-unknown-linux-gnu --all-targets --all-features -p strate-fs-abstraction -p strate-fs-ext4 -p strate-fs-ramfs` | 101 | Pre-existing no_std bin test conflict: `#[alloc_error_handler]` / duplicate `panic_impl` in `strate-fs-ext4` & `strate-fs-ramfs` bin test targets |
| Abstraction tests | `cargo test --target x86_64-unknown-linux-gnu -p strate-fs-abstraction --all-features --lib --tests` | 0 | lib 10 + safe_math 23 + types 13 + unit 1 passed |
| Ext4 lib tests | `cargo test --target x86_64-unknown-linux-gnu -p strate-fs-ext4 --lib` | 0 | 4 passed |
| Ramfs lib tests | `cargo test --target x86_64-unknown-linux-gnu -p strate-fs-ramfs --lib` | 0 | 13 passed |
| Component bin checks | `cargo check -p strate-fs-ext4 --bin fs-ext4-strate --target x86_64-unknown-linux-gnu`; `cargo check -p strate-fs-ramfs --bin strate-fs-ramfs --target x86_64-unknown-linux-gnu` | 0; 0 | compile OK |
| L2 focused VFS/volmgr | `cargo test --manifest-path workspace/kernel-l2-tests/Cargo.toml --test kernel_vfs_fd --test kernel_vfs_scheme --test kernel_volmgr --test kernel_pipes --test kernel_vfs_mount --test kernel_vfs_ramfs --test kernel_vfs_pty` | 0 | kernel_pipes 13, kernel_vfs_fd 17, kernel_vfs_mount 3, kernel_vfs_pty 1, kernel_vfs_ramfs 5, kernel_vfs_scheme 7, kernel_volmgr 22 (68 passed) |
| L2 full suite | `cargo test --manifest-path workspace/kernel-l2-tests/Cargo.toml` | 101 | Pre-existing unrelated test harness compile failures in `tests/kernel_rwlock.rs` / `tests/profiling.rs` (mirror shims missing); focused VFS/volmgr suite above passes |
| XFS repo manifest | `cargo test --manifest-path workspace/components/strate-fs-xfs/xfs-rs/Cargo.toml --lib` | 101 | Excluded crate cannot parse manifest (`workspace.package.edition` inherited without workspace root; dependency path broken) |
| XFS parser temp harness | temporary copy of `xfs-rs` with local path dependency (`--features alloc`), `cargo test --lib` | 0 | 31 passed, 0 failed (temp copy removed; repo manifest untouched) |
