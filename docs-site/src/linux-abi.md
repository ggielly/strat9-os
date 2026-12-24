# Linux ABI & OCI Bundles

Strat9-OS can run unmodified Linux x86_64 ELF binaries through an opt-in
**Linux syscall personality** and boot OCI bundles as silos.

## Kernel personality

The process structure carries a [`ProcessAbi`](../workspace/kernel/src/process/process.rs)
value:

| ABI | Syscall numbers | Wire formats |
|-----|-----------------|--------------|
| `Native` (default) | Strat9 blocks 0–999 | Strat9 `FileStat`, `DirentHeader`, ... |
| `Linux` | Linux x86_64 `__NR_*` | Linux `struct stat`, `utsname`, `dirent64`, ... |

Switching is explicit and one-way:

- `SYS_PROC_SET_ABI` (313) with `PROC_ABI_LINUX` (1) selects the Linux ABI for
  a single-threaded native process. `PROC_ABI_NATIVE` (0) is only accepted
  when the process is already native.
- `SILO_FLAG_LINUX_ABI` (`1 << 5`) in `SiloConfig::flags` makes every task
  started in that silo Linux-ABI. `strate-init` sets it from
  `linux_abi = true` on a `[[silos]]` entry; the OCI path sets it
  automatically.
- The personality is inherited by `fork(2)` and preserved by `execve(2)`.

`__strat9_syscall_dispatch` checks the current process before matching
numbers and routes Linux processes to `kernel/src/syscall/linux.rs`. There is
no fallback between number spaces: Linux `read(2)` is 0, which is
`SYS_NULL` on Strat9, and the reverse would be worse than `ENOSYS`.

Handlers translate onto the existing Strat9 primitives, so silo path policy
(`enforce_path_for_current_task`), capability checks, memory accounting and
the VFS scheme stack keep applying.

### Implemented syscalls

File and metadata: `read`, `write`, `open`, `openat`, `close`, `lseek`,
`pread64`, `pwrite64`, `readv`, `writev`, `stat`, `lstat`, `fstat`,
`newfstatat`, `getdents64`, `getcwd`, `chdir`, `fchdir`, `rename`, `mkdir`,
`rmdir`, `link`, `unlink`, `symlink`, `readlink`, `chmod`, `fchmod`, `umask`,
`access`, `faccessat`, `faccessat2`, `utimensat`, `truncate`, `ftruncate`,
`fcntl`, `fsync`, `fdatasync`, `dup`, `dup2`, `dup3`, `pipe`, `pipe2`, `poll`,
`ppoll`, `ioctl` (returns `ENOTTY`), `flock`.

Sockets (AF_INET, over the `/net` VFS scheme): `socket`, `bind`, `connect`,
`listen`, `accept`, `accept4`, `sendto`, `recvfrom`, `getsockname`,
`getpeername`, `setsockopt`, `getsockopt`, `shutdown`. A Linux socket fd is a
normal process fd reserved with a `/dev/null` placeholder plus a slot in the
per-process `LinuxSocketTable`; read/write/close/dup/fcntl/poll inspect that
table first. TCP connect opens `/net/tcp/connect/<ip>/<port>[/<local_port>]`;
TCP listen opens `/net/tcp/accept/<port>`, accept reads the 8-byte fid and
opens `/net/tcp/adopt/<fid>`; UDP uses `/net/udp/bind/<port>`,
`/net/udp/connect/<ip>/<port>` and ephemeral `/net/udp/send/<ip>/<port>`.
Paths are checked with the same silo unveil policy as `/net` access.
Not covered: `socketpair`/`AF_UNIX`, `sendmsg`/`recvmsg`, `epoll`, and
non-blocking accept pools beyond immediate `EAGAIN`/yield retry.

Memory: `mmap` (anonymous and file-backed `MAP_PRIVATE`), `munmap`,
`mprotect`, `brk`, `mremap`, `madvise` (no-op).

Process and signals: `fork`, `vfork`, `clone` (without `CLONE_VM`), `execve`,
`exit`, `exit_group`, `wait4` (zeroed rusage), `getpid`, `gettid`, `getppid`,
`getuid`, `geteuid`, `getgid`, `getegid`, `setuid`, `setgid`, `getpgrp`,
`getpgid`, `setpgid`, `setsid`, `getsid`, `kill`, `tkill`, `tgkill`,
`rt_sigaction`, `rt_sigprocmask`, `rt_sigreturn`, `rt_sigpending`,
`rt_sigsuspend`, `rt_sigtimedwait`, `sigaltstack`, `getitimer`, `setitimer`,
`uname`, `arch_prctl`, `set_tid_address`, `set_robust_list`,
`get_robust_list`, `futex` (wait/wake), `sched_yield`, `nanosleep`,
`clock_gettime`, `clock_getres`, `clock_nanosleep`, `gettimeofday`,
`getrandom`, `prctl` (no-op), `personality` (no-op), `getrlimit`,
`setrlimit`.

### Not covered yet

- **Socket subset** above (no `socketpair`/`AF_UNIX`, `sendmsg`/`recvmsg`,
  `epoll`); `poll` reports socket readiness optimistically.
- **Threads via `clone(CLONE_VM)`** return `ENOSYS`; `clone3` is refused so
  libc falls back to `clone` where applicable. Single-threaded programs work.
- **Container isolation** is a per-silo **rootfs prefix** only: absolute
  paths are translated under the silo rootfs before the silo unveil policy is
  checked, and `PT_INTERP` is resolved inside that rootfs. Per-silo UTS
  nodename/domainname and the spec's `uid`/`gid` are applied to the launched
  task (`uname` reports them). Bind mounts whose source is an absolute path
  are applied as per-silo prefix redirections with read-only enforcement;
  `tmpfs`/`proc` style mounts without a host source are skipped, and full
  namespaces, cgroups and seccomp are not enforced yet. The `namespaces`
  list is carried in `SiloSpec` without being applied.
- **Dynamic linking** works when the interpreter is present under the silo
  rootfs (`/lib/...`); static Linux binaries run without one.
- `io_uring`, `rseq`, `statx`, `clone3`, `openat2`, `waitid`, `getcpu` and
  the rest of the table return `ENOSYS`.

## Running an OCI bundle

`workspace/components/oci-bundle` is a dependency-free `no_std` + `alloc`
crate that parses the OCI runtime `config.json` subset and compiles it into a
validated `SiloSpec`:

- JSON subset parser with the full string escape/surrogate set and a nesting
  cap (`json.rs`).
- OCI spec extraction: `process.args/env/cwd/user`, `root.path/readonly`,
  `hostname`, `domainname`, `mounts`, `linux.namespaces`, `annotations`
  (`spec.rs`).
- Compiler: normalises the bundle/rootfs/entrypoint/cwd/mount destinations,
  rejects any path escaping the bundle or rootfs, validates the container
  name and builds `SiloSpec` with `SILO_FLAG_LINUX_ABI`.

Host tests: `cargo test -p oci-bundle --target x86_64-unknown-linux-gnu`.

### Boot-time bundles

Add to the boot configuration (`silo.toml`):

```toml
[[silos]]
name = "demo"
family = "USR"
mode = "004"
oci_bundle = "/bundles/demo"
```

`strate-init` reads `/bundles/demo/config.json`, compiles it with
`oci-bundle`, forces `linux_abi = true`, pushes the plan's `argv`/`env`/`cwd`
with `SYS_SILO_SET_LAUNCH` and starts the resolved entrypoint as the silo's
`oci-container` strate. Unreadable or invalid bundles refuse the silo launch
with a diagnostic.

`SYS_SILO_SET_LAUNCH` (815) takes a `SiloLaunch` ABI structure (128 bytes)
pointing to NUL-separated `argv`/`env` buffers, optional `cwd`, `rootfs`,
`hostname` and `domainname`, `uid`/`gid`, and an optional array of
`SiloMountDesc { dest_ptr, dest_len, src_ptr, src_len, flags }` (40 bytes each,
`FLAG_READ_ONLY` = bit 0). The kernel copies them into the silo record: the ELF
loader builds the initial stack (`argc`/`argv`/`envp`/auxv), `PT_INTERP` is
resolved inside `rootfs`, the VFS prefix-maps every absolute path of the
silo's tasks under `rootfs` with longest-prefix bind mounts on top (and
`..`/dirfd escapes or writes to read-only mounts refused), `uname` reports the
silo UTS names, and the launched task gets the spec credentials.

The pure `linux_abi` / `oci_bundle` keys are validated by `init-config`
(absolute bundle path, no `..`) and covered by its host tests.

A plain Linux ELF can also be launched without an OCI bundle:

```toml
[[silos]]
name = "linux-bin"
family = "USR"
mode = "004"
linux_abi = true

[[silos.strates]]
name = "linux-bin"
binary = "/bin/hello-linux"
```

## Testing

- Host wire-format tests (`struct stat`, `utsname`, `dirent64`, open/mmap
  flag round-trips): `cargo test -p strat9-abi --target x86_64-unknown-linux-gnu --lib`
- OCI parser/compiler tests: `cargo test -p oci-bundle --target x86_64-unknown-linux-gnu`
- `init-config` / `strate-init` flag and bundle-path tests:
  `cargo test -p init-config -p strate-init --target x86_64-unknown-linux-gnu`
- Kernel selftest (`linux-abi-test`): a Ring-3 task with
  `ProcessAbi::Linux` runs a Linux-numbered program (`getpid`, `socket` +
  `close` over the `/dev/null` placeholder slot, `brk`, `uname` checking the
  `Linux` utsname bytes, `getuid`, `exit_group`). It runs in the selftest ISO
  after `fork-test` and logs `[linux-abi-test] summary: PASS`.
