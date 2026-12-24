# Linux ABI & OCI Bundles

Strat9-OS runs unmodified Linux x86_64 ELF binaries through an opt-in
**Linux syscall personality** and launches OCI bundles as silos.

## Kernel personality

`Process` carries a `ProcessAbi` value:

| ABI | Syscall numbers | Wire formats |
|-----|-----------------|--------------|
| `Native` (default) | Strat9 blocks 0–999 | Strat9 `FileStat`, `DirentHeader`, ... |
| `Linux` | Linux x86_64 `__NR_*` | Linux `struct stat`, `utsname`, `dirent64`, `sockaddr_in`, ... |

Selection is explicit and one-way:

- `SYS_PROC_SET_ABI` (313) with `PROC_ABI_LINUX` (1) switches a single-threaded
  native process; `PROC_ABI_NATIVE` (0) is only accepted when already native.
- `SILO_FLAG_LINUX_ABI` (`1 << 5`) makes every task started in a silo
  Linux-ABI. `strate-init` sets it from `linux_abi = true` or from an OCI
  bundle.
- The personality is inherited by `fork` and preserved by `execve`.

`__strat9_syscall_dispatch` checks the current process before matching numbers
and routes Linux processes to `kernel/src/syscall/linux.rs`. There is no
fallback between number spaces (`read(2)` is 0, `SYS_NULL` on Strat9).
Handlers translate onto existing Strat9 primitives, so silo path policy,
capabilities, memory accounting and VFS schemes keep applying.

### Implemented syscalls

File and metadata: `read`, `write`, `open`, `openat`, `openat2`, `close`, `lseek`,
`pread64`, `pwrite64`, `readv`, `writev`, `stat`, `lstat`, `fstat`,
`newfstatat`, `statx`, `getdents64`, `getcwd`, `chdir`, `fchdir`, `rename`, `mkdir`,
`rmdir`, `link`, `unlink`, `symlink`, `readlink`, `chmod`, `fchmod`, `umask`,
`access`, `faccessat`, `faccessat2`, `utimensat`, `truncate`, `ftruncate`,
`fcntl`, `fsync`, `fdatasync`, `dup`, `dup2`, `dup3`, `pipe`, `pipe2`, `poll`,
`ppoll`, `ioctl` (returns `ENOTTY`), `flock`.

Memory: `mmap` (anonymous and file-backed `MAP_PRIVATE`), `munmap`,
`mprotect`, `brk`, `mremap`, `madvise` (no-op).

Process and signals: `fork`, `vfork`, `clone` (fork-like and
`CLONE_VM|CLONE_THREAD` pthreads), `clone3` (thread creation up to 88-byte
args), `execve`, `exit`, `exit_group`, `wait4` (zeroed rusage), `waitid` (siginfo_t), `getpid`,
`gettid`, `getppid`,
`getuid`, `geteuid`, `getgid`, `getegid`, `setuid`, `setgid`, `getpgrp`,
`getpgid`, `setpgid`, `setsid`, `getsid`, `kill`, `tkill`, `tgkill`,
`rt_sigaction`, `rt_sigprocmask`, `rt_sigreturn`, `rt_sigpending`,
`rt_sigsuspend`, `rt_sigtimedwait`, `sigaltstack`, `getitimer`, `setitimer`,
`uname`, `arch_prctl`, `set_tid_address`, `set_robust_list`,
`get_robust_list`, `futex` (wait/wake), `sched_yield`, `nanosleep`,
`clock_gettime`, `clock_getres`, `clock_nanosleep`, `gettimeofday`,
`getrandom`, `rseq` (register/unregister, initial CPU ids), `prctl` (with
`PR_SET_NO_NEW_PRIVS`/`PR_GET_NO_NEW_PRIVS`, `PR_SET_SECCOMP`/`PR_GET_SECCOMP`,
other options no-op), `seccomp` (`SECCOMP_SET_MODE_FILTER`,
`SECCOMP_SET_MODE_STRICT`, `SECCOMP_GET_ACTION_AVAIL`,
`SECCOMP_GET_NOTIF_SIZES`), `personality` (no-op),
`getrlimit`, `setrlimit`, `prlimit64` (read-only), `time`, `getcpu`,
`sched_getaffinity`, `sched_setaffinity`.

Async I/O: `io_uring_setup` (425), `io_uring_enter` (426) and
`io_uring_register` (427) with Linux x86_64 ring layouts, READ/WRITE/READV/
WRITEV/FSYNC/CLOSE/POLL_ADD/SENDMSG/RECVMSG/SEND/RECV completions, queued
TIMEOUT/LINK_TIMEOUT and ACCEPT/CONNECT/OPENAT/OPENAT2/STATX/ASYNC_CANCEL
opcodes, linked SQE chains, an async retry queue (`IOSQE_ASYNC` and blocked
ops), dedicated-kthread SQPOLL (with `SQ_AFF` affinity and idle/wakeup), hardware
IOPOLL on AHCI `/dev/sda` with `O_DIRECT` (completions polled only on
`GETEVENTS`), and software IOPOLL hold/fail-closed for other devices and NOP.
Sockets: `socket` (AF_INET stream/dgram, AF_UNIX stream/dgram/seqpacket/raw), `bind`,
`connect`, `listen`, `accept`, `accept4`, `sendto`, `recvfrom`, `socketpair`
(AF_UNIX stream/dgram/seqpacket, in-memory queues), `sendmsg`, `recvmsg`,
`sendmmsg`, `recvmmsg`,
`getsockname`, `getpeername`, `poll`, `ppoll`,
`setsockopt`, `getsockopt`, `shutdown`, `epoll_create`, `epoll_create1`,
`epoll_ctl`, `epoll_wait`, `epoll_pwait`, `epoll_pwait2`.

- Each socket fd is a normal process fd reserved by a `/dev/null` placeholder
  plus a slot in the per-process `LinuxSocketTable`.
  `read`/`write`/`readv`/`writev`/`close`/`dup`/`dup2`/`dup3`/`fcntl`/`poll`/
  `epoll`/`fstat` check that table first.
- TCP connect opens `/net/tcp/connect/<ip>/<port>[/<local_port>]`; TCP listen
  opens `/net/tcp/accept/<port>`; accept reads the 8-byte fid and opens
  `/net/tcp/adopt/<fid>`. UDP uses `/net/udp/bind/<port>`,
  `/net/udp/connect/<ip>/<port>` and ephemeral `/net/udp/send/<ip>/<port>`
  (read on a bound UDP handle strips the 19-byte datagram header).
- `sendmsg`/`recvmsg` coalesce/scatter iovecs, honour `msg_name`, and decode/
  encode `SCM_RIGHTS` (`SOL_SOCKET`/`SCM_RIGHTS`, transferring VFS open files
  or `AF_UNIX` sockets with `MSG_CMSG_CLOEXEC`/`MSG_CTRUNC`),
  `SCM_CREDENTIALS` (`struct ucred` pid/uid/gid) and `SCM_SECURITY`
  (NUL-terminated security context string) in one combined control buffer.
- `SO_PASSCRED` and `SO_PASSSEC` (`setsockopt`/`getsockopt`) enable automatic
  sender credential and security-context delivery; explicit
  `SCM_CREDENTIALS`/`SCM_SECURITY` are accepted from `sendmsg`.
- `SO_PEERCRED` (`getsockopt`) returns the peer pid/uid/gid captured at
  `socketpair`, `connect`, `listen`/`accept` or datagram `connect` time.
  `SO_PEERSEC` returns the peer's NUL-terminated security context (updating
  `optlen`, returning `ERANGE` with the required length when the buffer is too
  small). `SCM_SECURITY` labels are derived from the task's silo
  (`strat9:silo:<id>` or `strat9:host`).
- `AF_UNIX` `SOCK_STREAM`/`SOCK_SEQPACKET` support pathname and abstract
  (leading-NUL) addresses for `bind`/`listen`/`connect`/`accept`: bindings are
  validated through the silo unveil path policy, scoped by IPC namespace, and
  removed on close.
- `AF_UNIX` `SOCK_DGRAM` supports pathname/abstract `bind`, `sendto`/`sendmsg`
  destinations, `connect` + `write`/`send`, and `recvfrom`/`recvmsg` source
  paths; `SOCK_SEQPACKET` preserves message boundaries across connected pairs.
- `AF_UNIX` `SOCK_RAW` provides datagram-like pathname/abstract `bind`,
  `connect`, `sendto`/`sendmsg`, connected `read`/`write` and `socketpair`
  support without returning sender addresses (`recvfrom` sets `addrlen=0`,
  `recvmsg` sets `msg_namelen=0`).
- `socketpair(AF_UNIX, ...)` supports stream, datagram and seqpacket modes over
  in-memory directional queues stored in the two slots (no VFS fds beyond the
  fd placeholders).
- `/net` paths go through the silo unveil policy. `poll`/`ppoll`,
  `epoll_wait`/`epoll_pwait`/`epoll_pwait2` and `recvmmsg` honour signed/
  timespec timeouts (0 immediate, negative/NULL infinite) and block on a
  shared wait queue woken by `AF_UNIX` send/accept/close events, seccomp
  listener notifications, VFS pipe data/space/close transitions (pipe fds
  report real `POLLIN`/`POLLOUT`/`POLLHUP` readiness instead of always-ready)
  and timer deadlines; timeout returns 0 for poll/epoll and `EAGAIN` for
  `recvmmsg` when no message arrived, while signals return `EINTR`.

### Not covered yet

- **Sockets**: `sendmmsg`/`recvmmsg` iterate the existing `sendmsg`/`recvmsg`
  paths and fill `msg_len`; `MSG_WAITFORONE` switches subsequent `recvmmsg`
  iterations to nonblocking and returns once the currently available messages
  are drained without waiting for another.
  `connect` waits up to 5s for ESTABLISHED via `/net/tcp/connections` when that
  info file is available (and returns `ECONNREFUSED` on CLOSED); without it it
  returns after the connect handle opens. `accept` fills the peer address from
  the same listing when available.
- **Threads**: `clone(CLONE_VM|CLONE_THREAD)` and `clone3` create pthread-style
  threads sharing the process address space, fd table, signal actions and
  credentials; the child resumes at the parent's syscall return RIP with
  `RAX=0`, the supplied stack, optional TLS (`CLONE_SETTLS`) and
  `parent_tid`/`child_tid`/`CLONE_CHILD_CLEARTID` handling. `clone3` accepts
  64..88-byte `clone_args`, `set_tid*`/`cgroup`/`CLONE_PIDFD` return errors and
  namespace clone flags return `ENOSYS`. `clone(CLONE_VM)` without
  `CLONE_THREAD` is rejected with `EINVAL`. Threads are reaped by normal
  process wait rather than detached async reaping.
- **`statx`/`rseq`/`openat2`**: `statx` fills the basic 256-byte record
  (`STATX_BASIC_STATS`). `rseq` validates the 32-byte aligned registration,
  fills `cpu_id_start`/`cpu_id` at registration, enforces single registration
  (`EBUSY`) and refreshes the CPU ids at context-switch safe points when the
  task migrates. `openat2` validates `open_how` size/flags/mode and common
  `RESOLVE_*` bits, rejects `RESOLVE_BENEATH|RESOLVE_IN_ROOT` together, and
  enforces `RESOLVE_BENEATH` (EXDEV on absolute/escaping paths),
  `RESOLVE_IN_ROOT` (component clamping at the dirfd/cwd base),
  `RESOLVE_NO_XDEV` (mount-scheme comparison) and a best-effort
  `RESOLVE_NO_SYMLINKS` walk (ELOOP). `RESOLVE_NO_MAGICLINKS` and
  `RESOLVE_CACHED` are accepted as no-ops.
- **Namespaces**: `linux.namespaces` maps every OCI type (`pid`, `uts`,
  `mount`, `ipc`, `network`, `user`, `cgroup`, `time`) to a validated
  `SiloLaunch::namespace_flags` bit. `pid` enables per-silo local PIDs from 1;
  `getpid`/`gettid`/`getppid`/`fork`/`wait4`/`kill`/`tkill`/`tgkill` and
  process-group calls translate between local and global IDs, with
  group/broadcast signals refused inside a PID namespace. `uts` and `mount`
  match the per-silo hostname/domainname and rootfs/bind-mount views. `ipc`
  scopes the v1 and v2 namespace binding tables by silo id (a silo with
  `NS_FLAG_IPC` no longer resolves endpoints bound by the host or another
  silo); the global VFS mount table is still shared by IPC port mount paths.
  `time` applies per-silo nanosecond offsets to `CLOCK_MONOTONIC` and
  `CLOCK_BOOTTIME` (via `SiloLaunch::time_monotonic_offset_ns` /
  `time_boottime_offset_ns`, populated from the
  `org.strat9.time.monotonic_offset_ns` / `org.strat9.time.boottime_offset_ns`
  annotations) for `clock_gettime`, `clock_getres` and absolute
  `clock_nanosleep`; `CLOCK_REALTIME` and relative sleeps are unaffected.
  `user` applies OCI `linux.uidMappings`/`linux.gidMappings` (loaded through
  `SiloLaunch::uid_map_*`/`gid_map_*` `SiloIdMap` arrays): task credentials are
  stored as host ids after launch mapping, and Linux
  `getuid`/`geteuid`/`getgid`/`getegid`/`setuid`/`setgid` translate
  container <-> host ids, reject unmapped ids with `EINVAL`, and treat a host
  euid mapping to container uid 0 as namespace root. `cgroup` maintains a
  per-silo hierarchical tree rooted at `/` built from OCI `linux.cgroupsPath`
  (`SiloLaunch::cgroups_path_*`): controllers (`memory`/`cpu`/`pids`) are
  inherited and can only be narrowed in children, per-node limits exist for
  memory, CPU shares/quota/period and pids, and effective limits compose along
  the path (minimum non-zero memory/pids, most restrictive CPU quota/period
  ratio, nearest-ancestor shares). Silo leaf limits sync with `SiloConfig`
  and `kernel_limit_silo`. `cgroup` exposes a read-only per-silo cgroup
  namespace at `/sys/fs/cgroup`: a silo with `NS_FLAG_CGROUP` sees its cgroup
  leaf (`cgroupsPath`) as `/`, ancestors and sibling paths return `ENOENT`,
  and `/proc/<pid>/cgroup` reports `0::/`; silos without the flag see their
  per-silo tree rooted at `/`. The view exposes controllers, limits, current
  usage/task counts and child nodes via `cgroup.*`, `memory.*`, `cpu.*` and
  `pids.*` files, and silo trees are isolated from each other. The silo leaf
  controls `memory.max`, `cpu.max`, `cpu.shares` and `pids.max` are writable;
  writes are applied to the silo config/memory account and clamped to ancestor
  limits (`max` cannot widen past a parent ceiling), while other files stay
  read-only. `network` routes the silo's `/net` prefix to an
  in-kernel per-namespace backend keyed by the silo id: each namespace owns
  separate TCP listeners/connections/fids and UDP port/datagram tables (no
  host `/net` userspace strate and no cross-namespace endpoint/fid leakage);
  tasks without `NS_FLAG_NET` keep using the host `/net` mount. Each namespace
  has a loopback interface `lo` (`127.0.0.1/8`, up) plus configurable external
  interfaces and a default route exposed through the `/net` control paths:
  `/net/ifaces` lists interfaces, `/net/ifaces/<name>/addr` reads or writes
  `a.b.c.d/prefix` (or `none` to remove a non-loopback interface),
  `/net/ifaces/<name>/up` reads/writes `1`/`0`, `/net/routes/default` reads or
  writes `via <gateway>` (or `none`), and `/net/routes/table` snapshots all
  interfaces, connected subnet routes and the default route. External
  interface addresses must be unique across network namespaces; connected and
  default-gateway routes forward TCP and UDP between namespaces through the
  shared virtual external segment (gateway namespaces forward toward a
  connected destination, bounded to 8 hops) while unconfigured namespaces stay
  loopback-only and isolated. UDP datagrams carry the resolved interface
  source address in the 19-byte header.
- **Silo cgroup controllers and seccomp**: OCI `linux.resources` maps
  `memory.limit`/`reservation`, `cpu.shares`/`quota`/`period` and
  `pids.limit` onto `SiloConfig` limits (kernel memory account, scheduler
  bandwidth and max task checks). OCI `linux.seccomp` parses `defaultAction`,
  architectures and syscall rules; `strate-init` converts syscall names to
  Linux x86_64 numbers and passes `seccomp_default`/`SiloSeccompRule` to
  `SILO_SET_LAUNCH`. The Linux dispatcher enforces allow (`0`), errno (`EPERM`,
  `1`) and kill (`SIGSYS`, `2`) actions.
- **Classic BPF seccomp**: `prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, ...)` and
  `seccomp(SECCOMP_SET_MODE_FILTER, ...)` require `PR_SET_NO_NEW_PRIVS` and load
  validated `sock_filter` programs (up to 4096 instructions, max 32 filters).
  The interpreter evaluates `struct seccomp_data` (`nr`, `arch`, instruction
  pointer, six args) with classic BPF load/store/ALU/jump instructions and maps
  `SECCOMP_RET_ALLOW`/`LOG` (allow), `SECCOMP_RET_ERRNO` (custom errno),
  `SECCOMP_RET_TRAP` (`SIGSYS`), `SECCOMP_RET_KILL_PROCESS`/`KILL_THREAD`
  (`SIGSYS`), `SECCOMP_RET_TRACE` (`-ENOSYS`, no tracer attached) and
  `SECCOMP_RET_USER_NOTIF`. `SECCOMP_RET_TRAP` delivers `SIGSYS`; with an
  `SA_SIGINFO` handler the kernel builds a 128-byte Linux `siginfo_t`
  (`si_signo=31`, `si_code=SYS_SECCOMP`, `si_syscall`, `si_arch`,
  `si_call_addr`) plus a zeroed 968-byte `ucontext_t` on the user stack and
  passes them in `rsi`/`rdx` alongside the signal number in `rdi`. Filters stack across loaded programs
  (kill > trap > errno > user-notif > trace > allow), are inherited across
  `fork`, and combine with silo seccomp rules. Linux `clone(CLONE_THREAD)`
  threads share the owning `Process`, so `SECCOMP_FILTER_FLAG_TSYNC` filters
  apply immediately to all existing threads in the thread group (verified by a
  thread spawned before the `TSYNC` install).
- **Seccomp user notifications**: each `SECCOMP_SET_MODE_FILTER` with
  `SECCOMP_FILTER_FLAG_NEW_LISTENER` returns an independent listener fd and
  attaches it to that filter; filter stacks are evaluated newest-first so the
  most recently installed matching `USER_NOTIF` filter (and listener) wins.
  Target tasks block until replied. Listener `ioctl`s:
  `SECCOMP_IOCTL_NOTIF_RECV` (80-byte `seccomp_notif`), `NOTIF_SEND` (24-byte
  `seccomp_notif_resp`, `SECCOMP_USER_NOTIF_FLAG_CONTINUE` resumes syscall,
  otherwise `error`/`val` is returned), `NOTIF_ID_VALID`, and `NOTIF_ADDFD`
  (24-byte `seccomp_notif_addfd`, 0x40182103) which installs a duplicate of
  the listener's `srcfd` into the notified target task (auto fd or
  `SECCOMP_ADDFD_FLAG_SETFD`/`newfd`, `O_CLOEXEC` via `newfd_flags`, optional
  atomic `SECCOMP_ADDFD_FLAG_SEND` reply with the new fd as return value),
  including cross-process targets created by `fork` and Linux socket fds.
  Listener fds are pollable; closing one listener cancels only that filter's
  notifications with `ENOSYS` while other listeners keep working, and
  `SECCOMP_GET_NOTIF_SIZES` reports `{notif:80, resp:24, data:64}`.
- **Legacy seccomp strict mode**: `prctl(PR_SET_SECCOMP, SECCOMP_MODE_STRICT)`
  or `seccomp(SECCOMP_SET_MODE_STRICT)` permits only `read`, `write`,
  `rt_sigreturn` and `exit`; any other syscall terminates the task with
  `SIGKILL`. Strict mode and BPF filters are mutually exclusive, `fork`
  inherits the mode, and `PR_GET_SECCOMP` reports 1 (strict) or 2 (filter).
- **`io_uring`** uses Linux x86_64 SQ/CQ/SQE mappings via `IORING_OFF_*` and
  supports NOP/READ/WRITE/READV/WRITEV/FSYNC/CLOSE/POLL_ADD/SENDMSG/RECVMSG/
  SEND/RECV plus advanced opcodes ACCEPT, CONNECT, OPENAT, OPENAT2, STATX and
  ASYNC_CANCEL, buffer/file registration, `IOSQE_ASYNC`, `IOSQE_IO_LINK`/
  `IOSQE_IO_HARDLINK`, `IOSQE_CQE_SKIP_SUCCESS`, and linked chains with
  `IORING_OP_LINK_TIMEOUT` (expiry cancels the target with `-ECANCELED` and
  delivers `-ETIME` on the timeout; early completion cancels the timeout with
  `-ECANCELED`). Requests that would block are parked in a per-ring async queue
  and retried by `io_uring_enter` waits and the post-switch deferred worker.
  `IORING_SETUP_SQPOLL` spawns a dedicated kernel polling thread that borrows
  the owner's address space/fd table, consumes posted SQEs and retries pending
  async requests without requiring `enter`. `IORING_SETUP_SQ_AFF` requires
  SQPOLL and an online `sq_thread_cpu` (echoed in params) and pins the thread
  through the scheduler affinity mask/home CPU; after `sq_thread_idle` ms
  without SQ or pending work the thread sets `IORING_SQ_NEED_WAKEUP` and
  blocks on its wake queue until `IORING_ENTER_SQ_WAKEUP` kicks it or the ring
  is closed. `IORING_SETUP_IOPOLL` READ/WRITE on an `O_DIRECT` `/dev/sda`
  handle uses a real hardware-polled AHCI path: `BlkDevScheme::polled_read`/
  `polled_write` validate sector alignment and range, submit the command with
  PRDT interrupt-on-completion cleared and the port IRQ disabled, and return
  the AHCI port token. Submission parks the request; non-`GETEVENTS` enters
  and the deferred worker never poll or complete it. Only
  `io_uring_enter(..., IORING_ENTER_GETEVENTS, ...)` polls PxCI/PxIS, copies
  read data from the DMA buffer, frees it, releases the port lock, and emits
  the CQE. Missing `O_DIRECT` returns `-EINVAL`; unsupported schemes/devices
  (e.g. `/dev/vda` virtio-blk, `/dev/nvme0n1`) default to `-EOPNOTSUPP`
  rather than silently using software. Other opcodes (e.g. NOP) keep the
  software hold in `LinuxIoUring.deferred_cqes` until `GETEVENTS`. The QEMU
  selftest command line attaches a per-run 1 MiB raw disk on the q35 AHCI
  controller and the Ring-3 test verifies write/read round-trip and the
  non-`O_DIRECT` rejection.
  Registered buffers support `IORING_OP_READ_FIXED`/`WRITE_FIXED` with bounds
  checks against the registered iovec; registered files support
  `IOSQE_FIXED_FILE`, sparse `-1` slots and `IORING_REGISTER_FILES_UPDATE`
  (offset/reserved/fds struct, `-2` skip entries); `IORING_OP_FILES_UPDATE`
  applies the same update from an SQE (`fd`=offset, `addr`=fds array, `len`=count).
  `IOSQE_IO_DRAIN` inserts an ordering barrier behind all earlier pending
  requests and blocks later ones until the drain request completes.
  Additional advanced opcodes: `IORING_OP_FALLOCATE` uses the Linux SQE layout
  (`len` = mode, `addr` = length, `off` = offset) and supports mode `0`
  (extent growth), `FALLOC_FL_KEEP_SIZE`, `FALLOC_FL_PUNCH_HOLE|KEEP_SIZE`,
  `FALLOC_FL_ZERO_RANGE` with/without `KEEP_SIZE`, `FALLOC_FL_COLLAPSE_RANGE`,
  `FALLOC_FL_INSERT_RANGE`, and `FALLOC_FL_UNSHARE_RANGE` with/without
  `KEEP_SIZE`; unsupported combinations return `-EOPNOTSUPP` and invalid
  ranges/lengths return `-EINVAL`. `IORING_OP_FADVISE` validates the fd (advice
  is a no-op), `IORING_OP_MADVISE` is a no-op, `IORING_OP_SYNC_FILE_RANGE`
  uses fsync semantics, and `IORING_OP_SHUTDOWN` takes `how` in `len`.
  `IORING_OP_SPLICE` uses the Linux fields (`fd`=out, `off`=off_out,
  `addr`=`splice_off_in` with `-1` for current offset, `len` bytes,
  `splice_fd_in`=input fd with `SPLICE_F_FD_IN_FIXED`, `op_flags`=splice
  flags): it requires one endpoint to be a pipe, rejects pipe-to-pipe with
  `-EINVAL`, supports `SPLICE_F_NONBLOCK` (returning `-EAGAIN` immediately
  instead of parking/retrying), accepts `SPLICE_F_MOVE`/`MORE`/`GIFT` as
  Linux splice hints, updates offsets only when explicit pointers/fields are
  used, and retains a stream-copy fallback for legacy non-pipe file pairs.
  `IORING_OP_TEE` validates splice flags, duplicates pipe-to-pipe data without
  consuming the source, rejects non-pipe handles with `-EINVAL`, and honors
  `SPLICE_F_NONBLOCK` for empty open pipes (otherwise park/retry). Linux
  syscalls `splice(275)`, `tee(276)` and `fallocate(285)` share the same VFS
  helpers, including user offset-pointer readback for `splice`. `IOSQE_IO_DRAIN`
  barriers were verified with linked requests (success continuation and
  soft-link failure cancellation) and across submission batches where the
  drain waits on a timeout parked by an earlier `io_uring_enter`;
  `SPLICE_F_FD_IN_FIXED` is covered by the selftest.
- **Scope limitation — hardware IOPOLL**: `IORING_SETUP_IOPOLL` hardware
  polling is implemented for AHCI `/dev/sda` only, requires `O_DIRECT`, and
  supports READ/WRITE (and READ_FIXED/WRITE_FIXED) sector-aligned transfers;
  completions are polled only on `GETEVENTS` and verified by the Ring-3
  selftest. Software IOPOLL hold remains for NOP and other non-block opcodes.
  virtio-blk (`/dev/vda`) and NVMe (`/dev/nvme0n1`) do not expose a polled
  completion API and fail closed with `-EOPNOTSUPP` instead of falling back to
  software emulation. The native `async_io` ring still uses the IRQ-driven
  AHCI path.
- **Other scope notes**: SPLICE page-level zero-copy is not applicable to the
  in-memory byte-array VFS; `SPLICE_F_MOVE` follows Linux's post-2.6.21 hint
  semantics.

## Container namespace (per silo)

`SiloLaunch` (232 bytes, `SYS_SILO_SET_LAUNCH` = 815) configures:

| Field | Effect |
|---|---|
| `argv_ptr`/`argv_len`, `env_ptr`/`env_len` | initial `argc/argv/envp` stack (NUL-separated buffers) |
| `cwd_ptr`/`cwd_len` | initial container-visible working directory |
| `root_ptr`/`root_len` | per-silo rootfs prefix |
| `root_flags` | bit 0 = rootfs read-only (writes under the rootfs are refused) |
| `hostname_ptr`/`hostname_len`, `domainname_ptr`/`domainname_len` | per-silo UTS names (`uname`) |
| `uid`, `gid` | task credentials applied at start |
| `namespace_flags` | `NS_FLAG_*`: bit 0 PID, bit 1 UTS, bit 2 mount, bit 3 IPC, bit 4 network, bit 5 user, bit 6 cgroup, bit 7 time |
| `seccomp_default` | default seccomp action (`0` allow, `1` EPERM, `2` SIGSYS/kill) |
| `seccomp_rules_ptr`/`seccomp_rules_count` | array of `SiloSeccompRule { nr: u32, action: u32 }` (8 bytes each, max 512) |
| `time_monotonic_offset_ns` | time namespace `CLOCK_MONOTONIC` offset (two's-complement `i64`, applies with `NS_FLAG_TIME`) |
| `time_boottime_offset_ns` | time namespace `CLOCK_BOOTTIME` offset (two's-complement `i64`, applies with `NS_FLAG_TIME`) |
| `uid_map_ptr`/`uid_map_count`, `gid_map_ptr`/`gid_map_count` | arrays of `SiloIdMap { container_id: u32, host_id: u32, size: u32, _reserved: u32 }` (16 bytes each, max 32) for `NS_FLAG_USER` |
| `cgroups_path_ptr`/`cgroups_path_len` | NUL-terminated OCI `linux.cgroupsPath` normalized per-silo cgroup tree path |
| `mounts_ptr`/`mounts_count` | up to 32 `SiloMountDesc { dest_ptr, dest_len, src_ptr, src_len, flags }` (40 bytes each) |

Mount flags: bit 0 `FLAG_READ_ONLY`, bit 1 `FLAG_TMPFS`.
Longest-prefix destination matching applies bind mounts over the rootfs; a
read-only mount refuses writes; `..` and dirfd-relative resolves cannot escape
the rootfs or mount sources. `FLAG_TMPFS` creates a private `RamfsScheme`
mount backed by a hidden host prefix (`/.silo-mounts/<sid>-<seq>`) unmounted
on reconfiguration/destroy. `proc`/`sysfs` mounts map to the host `/proc` and
`/sys` schemes.

`PT_INTERP` is resolved inside the silo rootfs for silo starts and `execve`.

## Running an OCI bundle

`workspace/components/oci-bundle` parses the OCI `config.json` subset and
compiles a validated `SiloSpec`:

- dependency-free JSON parser with escapes/surrogates and a depth cap;
- `process.args/env/cwd/user`, `root.path/readonly`, `hostname`, `domainname`,
  `mounts`, `linux.namespaces`, `linux.resources` (memory/cpu/pids limits),
`linux.seccomp` (default action + syscall rules), `annotations`;
- path validation: bundle/rootfs/entrypoint/cwd/mount destinations normalised,
  escapes rejected, container name validated, `SILO_FLAG_LINUX_ABI` set.

Host tests: `cargo test -p oci-bundle --target x86_64-unknown-linux-gnu`.

### Boot-time bundles

```toml
[[silos]]
name = "demo"
family = "USR"
mode = "004"
oci_bundle = "/bundles/demo"
```

`strate-init` reads `/bundles/demo/config.json`, compiles it, forces
`linux_abi = true`, pushes `argv`/`env`/`cwd`/rootfs/UTS/`uid`/`gid`/mounts/PID
namespace flags through `SYS_SILO_SET_LAUNCH`, and starts the entrypoint as
the silo's `oci-container` strate. Unreadable or invalid bundles refuse the
silo launch with a diagnostic. `mounts` handling:

- absolute `source` → bind mount;
- `type = "tmpfs"` → `FLAG_TMPFS` private ramfs;
- `type = "proc"` / `"sysfs"` without absolute source → host `/proc` / `/sys`.

A plain Linux ELF can also be launched with `linux_abi = true` on a silo and a
normal `[[silos.strates]]` binary.

## Testing

- ABI wire tests (`stat`, `utsname`, `dirent64`, open/mmap flags, sockaddr_in,
  `/net` path formatting, `SiloLaunch`/`SiloMountDesc` layouts):
  `cargo test -p strat9-abi --target x86_64-unknown-linux-gnu`
- OCI parser/compiler tests: `cargo test -p oci-bundle --target x86_64-unknown-linux-gnu`
- init tests: `cargo test -p init-config -p strate-init --target x86_64-unknown-linux-gnu`
- Kernel selftest (`linux-abi-test`): a Ring-3 task with `ProcessAbi::Linux`
  runs `getpid`, `socket`+`close`, `brk`, `uname` (checking the `Linux`
  utsname bytes), `getuid`, `rseq` register/busy/unregister, `statx`,
  `openat2` (including `RESOLVE_BENEATH`), `io_uring` setup/enter/register
  with POLL_ADD/SENDMSG/RECVMSG/TIMEOUT/OPENAT/ACCEPT/CONNECT, `IOSQE_ASYNC`,
  linked `LINK_TIMEOUT` (expiry and early-cancel paths), dedicated SQPOLL
  kthread auto-submit, idle `NEED_WAKEUP` and `SQ_WAKEUP` wakeup, software
  IOPOLL NOP completion hold until `GETEVENTS`, hardware IOPOLL AHCI `/dev/sda`
  `O_DIRECT` write/read round-trip with CQ hidden until `GETEVENTS` plus
  non-`O_DIRECT` `-EINVAL`, fixed buffer/file ops with
  `IOSQE_FIXED_FILE` + `REGISTER_FILES_UPDATE`, `IOSQE_IO_DRAIN` barrier and
  interface/route control files (`/net/ifaces/eth0/addr|up`,
  `/net/routes/default|table`) with local routed TCP/UDP, `SQ_AFF` validation,
  `FILES_UPDATE` SQE op, `FALLOCATE` modes (keep-size, punch-hole, zero,
  collapse, insert, unshare), `FADVISE`/`MADVISE`, `SYNC_FILE_RANGE`,
  `SHUTDOWN`, `SPLICE` flags/pipe paths including fixed input fd and
  `SPLICE_F_NONBLOCK`/pending retry, `TEE`, Linux `splice`/`tee`/`fallocate`
  syscalls, `IOSQE_IO_DRAIN` with linked failure/continuation and
  cross-batch timeout ordering, `TSYNC` propagation to a pre-existing thread,
  ADDFD to a `fork`ed process and to a Linux socket fd, `SA_SIGINFO`
  `SECCOMP_RET_TRAP` siginfo capture, pipe poll readiness/wakeup and
  `MSG_WAITFORONE`, network-namespace TCP/UDP loopback
  (`bind`/`listen`/`connect`/`accept`/adopt and UDP datagrams),
  cgroup-namespace `/sys/fs/cgroup` reads, path-isolation checks and writable
  limit controls with parent-limit clamping plus `/proc/self/cgroup`,
  independent USER_NOTIF listeners and `NOTIF_ADDFD` auto/SETFD/CLOEXEC/SEND
  injection; scheme-level cgroup/network namespace isolation and cross-namespace
  gateway routing checks in `silo-test`,
  `getcpu`, `waitid`, `socketpair` I/O,
  pathname `AF_UNIX` `bind`/`listen`/`connect`/`accept`, `SCM_RIGHTS` over
  `sendmsg`/`recvmsg`, `AF_UNIX` `SOCK_DGRAM`/`SOCK_SEQPACKET` and
  `SCM_CREDENTIALS`, blocking `poll`/`epoll_wait`/`recvmmsg` timeout expiry and
  cross-thread wakeups, `epoll` wait, `sendmmsg`/`recvmmsg`,
  `clone(CLONE_VM|CLONE_THREAD)` and `clone3` thread creation, and
  `exit_group`. It runs in the selftest ISO after `fork-test` and logs
  `[linux-abi-test] summary: PASS`.
