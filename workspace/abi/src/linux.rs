// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2023-26 Guillaume Gielly
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//! Linux x86_64 ABI compatibility definitions for Strat9-OS.
//!
//! A Strat9 process running in the Linux personality receives the Linux
//! x86_64 syscall numbers and the wire layouts documented here. The kernel
//! translates them onto Strat9 primitives; userspace (OCI runtime, test
//! fixtures) shares these definitions so the two sides cannot drift.
//!
//! Only definitions that are part of the Linux user/kernel contract live in
//! this module: syscall numbers, `O_*`/`MAP_*`/`PROT_*` flags and the wire
//! structs returned to userspace (`struct stat`, `utsname`, `dirent64`).
//! Everything Strat9-specific remains in the sibling modules.

use crate::{data::FileStat, flag::OpenFlags};
use zerocopy::{FromBytes, Immutable, IntoBytes};

// ── Syscall numbers (x86_64, asm/unistd_64.h) ────────────────────────────────

/// Linux x86_64 syscall numbers.
///
/// Kept as a module (rather than a large enum) so the dispatcher can match
/// them directly and unsupported calls fall through to `ENOSYS`.
pub mod nr {
    pub const READ: u64 = 0;
    pub const WRITE: u64 = 1;
    pub const OPEN: u64 = 2;
    pub const CLOSE: u64 = 3;
    pub const STAT: u64 = 4;
    pub const FSTAT: u64 = 5;
    pub const LSTAT: u64 = 6;
    pub const POLL: u64 = 7;
    pub const LSEEK: u64 = 8;
    pub const MMAP: u64 = 9;
    pub const MPROTECT: u64 = 10;
    pub const MUNMAP: u64 = 11;
    pub const BRK: u64 = 12;
    pub const RT_SIGACTION: u64 = 13;
    pub const RT_SIGPROCMASK: u64 = 14;
    pub const RT_SIGRETURN: u64 = 15;
    pub const IOCTL: u64 = 16;
    pub const PREAD64: u64 = 17;
    pub const PWRITE64: u64 = 18;
    pub const READV: u64 = 19;
    pub const WRITEV: u64 = 20;
    pub const ACCESS: u64 = 21;
    pub const PIPE: u64 = 22;
    pub const SCHED_YIELD: u64 = 24;
    pub const MREMAP: u64 = 25;
    pub const MADVISE: u64 = 28;
    pub const DUP: u64 = 32;
    pub const DUP2: u64 = 33;
    pub const NANOSLEEP: u64 = 35;
    pub const GETITIMER: u64 = 36;
    pub const SETITIMER: u64 = 38;
    pub const GETPID: u64 = 39;
    pub const SOCKET: u64 = 41;
    pub const CONNECT: u64 = 42;
    pub const ACCEPT: u64 = 43;
    pub const SENDTO: u64 = 44;
    pub const RECVFROM: u64 = 45;
    pub const SENDMSG: u64 = 46;
    pub const RECVMSG: u64 = 47;
    pub const RECVMMSG: u64 = 299;
    pub const SENDMMSG: u64 = 307;
    pub const SHUTDOWN: u64 = 48;
    pub const BIND: u64 = 49;
    pub const LISTEN: u64 = 50;
    pub const GETSOCKNAME: u64 = 51;
    pub const GETPEERNAME: u64 = 52;
    pub const SOCKETPAIR: u64 = 53;
    pub const SETSOCKOPT: u64 = 54;
    pub const GETSOCKOPT: u64 = 55;
    pub const CLONE: u64 = 56;
    pub const FORK: u64 = 57;
    pub const VFORK: u64 = 58;
    pub const EXECVE: u64 = 59;
    pub const EXIT: u64 = 60;
    pub const WAIT4: u64 = 61;
    pub const KILL: u64 = 62;
    pub const UNAME: u64 = 63;
    pub const FCNTL: u64 = 72;
    pub const FLOCK: u64 = 73;
    pub const FSYNC: u64 = 74;
    pub const FDATASYNC: u64 = 75;
    pub const SPLICE: u64 = 275;
    pub const TEE: u64 = 276;
    pub const FALLOCATE: u64 = 285;
    pub const TRUNCATE: u64 = 76;
    pub const FTRUNCATE: u64 = 77;
    pub const GETDENTS: u64 = 78;
    pub const GETCWD: u64 = 79;
    pub const CHDIR: u64 = 80;
    pub const FCHDIR: u64 = 81;
    pub const RENAME: u64 = 82;
    pub const MKDIR: u64 = 83;
    pub const RMDIR: u64 = 84;
    pub const CREAT: u64 = 85;
    pub const LINK: u64 = 86;
    pub const UNLINK: u64 = 87;
    pub const SYMLINK: u64 = 88;
    pub const READLINK: u64 = 89;
    pub const CHMOD: u64 = 90;
    pub const FCHMOD: u64 = 91;
    pub const UMASK: u64 = 95;
    pub const GETTIMEOFDAY: u64 = 96;
    pub const GETUID: u64 = 102;
    pub const GETGID: u64 = 104;
    pub const SETUID: u64 = 105;
    pub const SETGID: u64 = 106;
    pub const GETEUID: u64 = 107;
    pub const GETEGID: u64 = 108;
    pub const SETPGID: u64 = 109;
    pub const GETPPID: u64 = 110;
    pub const GETPGRP: u64 = 111;
    pub const SETSID: u64 = 112;
    pub const GETPGID: u64 = 121;
    pub const GETSID: u64 = 124;
    pub const RT_SIGPENDING: u64 = 127;
    pub const RT_SIGTIMEDWAIT: u64 = 128;
    pub const RT_SIGSUSPEND: u64 = 130;
    pub const SIGALTSTACK: u64 = 131;
    pub const UTIME: u64 = 132;
    pub const MKNOD: u64 = 133;
    pub const PERSONALITY: u64 = 135;
    pub const STATFS: u64 = 137;
    pub const FSTATFS: u64 = 138;
    pub const PRCTL: u64 = 157;
    pub const ARCH_PRCTL: u64 = 158;
    pub const GETRLIMIT: u64 = 97;
    pub const SETRLIMIT: u64 = 160;
    pub const GETTID: u64 = 186;
    pub const TKILL: u64 = 200;
    pub const TIME: u64 = 201;
    pub const FUTEX: u64 = 202;
    pub const SCHED_SETAFFINITY: u64 = 203;
    pub const SCHED_GETAFFINITY: u64 = 204;
    pub const EPOLL_CREATE: u64 = 213;
    pub const EPOLL_CREATE1: u64 = 291;
    pub const GETDENTS64: u64 = 217;
    pub const SET_TID_ADDRESS: u64 = 218;
    pub const WAITID: u64 = 247;
    pub const CLOCK_GETTIME: u64 = 228;
    pub const GETCPU: u64 = 309;
    pub const SECCOMP: u64 = 317;
    pub const STATX: u64 = 332;
    pub const RSEQ: u64 = 334;
    pub const OPENAT2: u64 = 437;
    pub const CLOCK_GETRES: u64 = 229;
    pub const CLOCK_NANOSLEEP: u64 = 230;
    pub const EXIT_GROUP: u64 = 231;
    pub const EPOLL_WAIT: u64 = 232;
    pub const EPOLL_CTL: u64 = 233;
    pub const TGKILL: u64 = 234;
    pub const UTIMES: u64 = 235;
    pub const OPENAT: u64 = 257;
    pub const MKDIRAT: u64 = 258;
    pub const FCHOWNAT: u64 = 260;
    pub const NEWFSTATAT: u64 = 262;
    pub const UNLINKAT: u64 = 263;
    pub const RENAMEAT: u64 = 264;
    pub const READLINKAT: u64 = 267;
    pub const FCHMODAT: u64 = 268;
    pub const FACCESSAT: u64 = 269;
    pub const PPOLL: u64 = 271;
    pub const SET_ROBUST_LIST: u64 = 273;
    pub const GET_ROBUST_LIST: u64 = 274;
    pub const UTIMENSAT: u64 = 280;
    pub const ACCEPT4: u64 = 288;
    pub const EPOLL_PWAIT: u64 = 281;
    pub const EPOLL_PWAIT2: u64 = 441;
    pub const DUP3: u64 = 292;
    pub const PIPE2: u64 = 293;
    pub const PRLIMIT64: u64 = 302;
    pub const GETRANDOM: u64 = 318;
    pub const FACCESSAT2: u64 = 439;
    pub const CLONE3: u64 = 435;
    pub const IO_URING_SETUP: u64 = 425;
    pub const IO_URING_ENTER: u64 = 426;
    pub const IO_URING_REGISTER: u64 = 427;
}

/// Linux x86_64 `io_uring` ABI constants (opcodes, SQE flags, setup and enter
/// flags). Mirrors `include/uapi/linux/io_uring.h`.
pub mod io_uring {
    pub const IORING_SETUP_IOPOLL: u32 = 1 << 0;
    pub const IORING_SETUP_SQPOLL: u32 = 1 << 1;
    pub const IORING_SETUP_SQ_AFF: u32 = 1 << 2;
    pub const IORING_SETUP_CQSIZE: u32 = 1 << 3;
    pub const IORING_SETUP_CLAMP: u32 = 1 << 4;
    pub const IORING_SETUP_ATTACH_WQ: u32 = 1 << 5;
    pub const IORING_SETUP_R_DISABLED: u32 = 1 << 6;

    pub const IORING_ENTER_GETEVENTS: u32 = 1 << 0;
    pub const IORING_ENTER_SQ_WAKEUP: u32 = 1 << 1;
    pub const IORING_ENTER_SQ_WAIT: u32 = 1 << 2;
    pub const IORING_ENTER_EXT_ARG: u32 = 1 << 3;
    pub const IORING_ENTER_REGISTERED_RING: u32 = 1 << 4;

    pub const IORING_SQ_NEED_WAKEUP: u32 = 1 << 0;
    pub const IORING_SQ_CQ_OVERFLOW: u32 = 1 << 1;
    pub const IORING_SQ_TASKRUN: u32 = 1 << 2;

    pub const IORING_CQ_EVENTFD_DISABLED: u32 = 1 << 0;

    pub const IOSQE_FIXED_FILE: u8 = 1 << 0;
    pub const IOSQE_IO_DRAIN: u8 = 1 << 1;
    pub const IOSQE_IO_LINK: u8 = 1 << 2;
    pub const IOSQE_IO_HARDLINK: u8 = 1 << 3;
    pub const IOSQE_ASYNC: u8 = 1 << 4;
    pub const IOSQE_BUFFER_SELECT: u8 = 1 << 5;
    pub const IOSQE_CQE_SKIP_SUCCESS: u8 = 1 << 6;

    pub const IORING_CQE_F_BUFFER: u32 = 1 << 0;
    pub const IORING_CQE_F_MORE: u32 = 1 << 1;

    pub const IORING_OP_NOP: u8 = 0;
    pub const IORING_OP_READV: u8 = 1;
    pub const IORING_OP_WRITEV: u8 = 2;
    pub const IORING_OP_FSYNC: u8 = 3;
    pub const IORING_OP_READ_FIXED: u8 = 4;
    pub const IORING_OP_WRITE_FIXED: u8 = 5;
    pub const IORING_OP_POLL_ADD: u8 = 6;
    pub const IORING_OP_POLL_REMOVE: u8 = 7;
    pub const IORING_OP_SYNC_FILE_RANGE: u8 = 8;
    pub const IORING_OP_SENDMSG: u8 = 9;
    pub const IORING_OP_RECVMSG: u8 = 10;
    pub const IORING_OP_TIMEOUT: u8 = 11;
    pub const IORING_OP_TIMEOUT_REMOVE: u8 = 12;
    pub const IORING_OP_ACCEPT: u8 = 13;
    pub const IORING_OP_ASYNC_CANCEL: u8 = 14;
    pub const IORING_OP_LINK_TIMEOUT: u8 = 15;
    pub const IORING_OP_CONNECT: u8 = 16;
    pub const IORING_OP_FALLOCATE: u8 = 17;
    pub const IORING_OP_OPENAT: u8 = 18;
    pub const IORING_OP_CLOSE: u8 = 19;
    pub const IORING_OP_FILES_UPDATE: u8 = 20;
    pub const IORING_OP_STATX: u8 = 21;
    pub const IORING_OP_READ: u8 = 22;
    pub const IORING_OP_WRITE: u8 = 23;
    pub const IORING_OP_FADVISE: u8 = 24;
    pub const IORING_OP_MADVISE: u8 = 25;
    pub const IORING_OP_SEND: u8 = 26;
    pub const IORING_OP_RECV: u8 = 27;
    pub const IORING_OP_OPENAT2: u8 = 28;
    pub const IORING_OP_SPLICE: u8 = 30;
    pub const IORING_OP_TEE: u8 = 33;
    pub const IORING_OP_SHUTDOWN: u8 = 34;

    pub const SPLICE_F_FD_IN_FIXED: u32 = 1 << 31;
    pub const IORING_REGISTER_FILES_SKIP: i32 = -2;
}

/// Map a Linux x86_64 syscall name (as used in OCI seccomp profiles) to its
/// syscall number.
pub fn syscall_number_by_name(name: &str) -> Option<u64> {
    match name {
        "read" => Some(0),
        "write" => Some(1),
        "open" => Some(2),
        "close" => Some(3),
        "stat" => Some(4),
        "fstat" => Some(5),
        "lstat" => Some(6),
        "poll" => Some(7),
        "lseek" => Some(8),
        "mmap" => Some(9),
        "mprotect" => Some(10),
        "munmap" => Some(11),
        "brk" => Some(12),
        "rt_sigaction" => Some(13),
        "rt_sigprocmask" => Some(14),
        "rt_sigreturn" => Some(15),
        "ioctl" => Some(16),
        "pread64" => Some(17),
        "pwrite64" => Some(18),
        "readv" => Some(19),
        "writev" => Some(20),
        "access" => Some(21),
        "pipe" => Some(22),
        "select" => Some(23),
        "sched_yield" => Some(24),
        "mremap" => Some(25),
        "msync" => Some(26),
        "mincore" => Some(27),
        "madvise" => Some(28),
        "shmget" => Some(29),
        "shmat" => Some(30),
        "shmctl" => Some(31),
        "dup" => Some(32),
        "dup2" => Some(33),
        "pause" => Some(34),
        "nanosleep" => Some(35),
        "getitimer" => Some(36),
        "alarm" => Some(37),
        "setitimer" => Some(38),
        "getpid" => Some(39),
        "sendfile" => Some(40),
        "socket" => Some(41),
        "connect" => Some(42),
        "accept" => Some(43),
        "sendto" => Some(44),
        "recvfrom" => Some(45),
        "sendmsg" => Some(46),
        "recvmsg" => Some(47),
        "shutdown" => Some(48),
        "bind" => Some(49),
        "listen" => Some(50),
        "getsockname" => Some(51),
        "getpeername" => Some(52),
        "socketpair" => Some(53),
        "setsockopt" => Some(54),
        "getsockopt" => Some(55),
        "clone" => Some(56),
        "fork" => Some(57),
        "vfork" => Some(58),
        "execve" => Some(59),
        "exit" => Some(60),
        "wait4" => Some(61),
        "kill" => Some(62),
        "uname" => Some(63),
        "semget" => Some(64),
        "semop" => Some(65),
        "semctl" => Some(66),
        "shmdt" => Some(67),
        "msgget" => Some(68),
        "msgsnd" => Some(69),
        "msgrcv" => Some(70),
        "msgctl" => Some(71),
        "fcntl" => Some(72),
        "flock" => Some(73),
        "fsync" => Some(74),
        "fdatasync" => Some(75),
        "truncate" => Some(76),
        "ftruncate" => Some(77),
        "getdents" => Some(78),
        "getcwd" => Some(79),
        "chdir" => Some(80),
        "fchdir" => Some(81),
        "rename" => Some(82),
        "mkdir" => Some(83),
        "rmdir" => Some(84),
        "creat" => Some(85),
        "link" => Some(86),
        "unlink" => Some(87),
        "symlink" => Some(88),
        "readlink" => Some(89),
        "chmod" => Some(90),
        "fchmod" => Some(91),
        "chown" => Some(92),
        "fchown" => Some(93),
        "lchown" => Some(94),
        "umask" => Some(95),
        "gettimeofday" => Some(96),
        "getrlimit" => Some(97),
        "getrusage" => Some(98),
        "sysinfo" => Some(99),
        "times" => Some(100),
        "ptrace" => Some(101),
        "getuid" => Some(102),
        "syslog" => Some(103),
        "getgid" => Some(104),
        "setuid" => Some(105),
        "setgid" => Some(106),
        "geteuid" => Some(107),
        "getegid" => Some(108),
        "setpgid" => Some(109),
        "getppid" => Some(110),
        "getpgrp" => Some(111),
        "setsid" => Some(112),
        "setreuid" => Some(113),
        "setregid" => Some(114),
        "getgroups" => Some(115),
        "setgroups" => Some(116),
        "setresuid" => Some(117),
        "getresuid" => Some(118),
        "setresgid" => Some(119),
        "getresgid" => Some(120),
        "getpgid" => Some(121),
        "setfsuid" => Some(122),
        "setfsgid" => Some(123),
        "getsid" => Some(124),
        "capget" => Some(125),
        "capset" => Some(126),
        "rt_sigpending" => Some(127),
        "rt_sigtimedwait" => Some(128),
        "rt_sigqueueinfo" => Some(129),
        "rt_sigsuspend" => Some(130),
        "sigaltstack" => Some(131),
        "utime" => Some(132),
        "mknod" => Some(133),
        "uselib" => Some(134),
        "personality" => Some(135),
        "ustat" => Some(136),
        "statfs" => Some(137),
        "fstatfs" => Some(138),
        "sysfs" => Some(139),
        "getpriority" => Some(140),
        "setpriority" => Some(141),
        "sched_setparam" => Some(142),
        "sched_getparam" => Some(143),
        "sched_setscheduler" => Some(144),
        "sched_getscheduler" => Some(145),
        "sched_get_priority_max" => Some(146),
        "sched_get_priority_min" => Some(147),
        "sched_rr_get_interval" => Some(148),
        "mlock" => Some(149),
        "munlock" => Some(150),
        "mlockall" => Some(151),
        "munlockall" => Some(152),
        "vhangup" => Some(153),
        "modify_ldt" => Some(154),
        "pivot_root" => Some(155),
        "_sysctl" => Some(156),
        "prctl" => Some(157),
        "arch_prctl" => Some(158),
        "adjtimex" => Some(159),
        "setrlimit" => Some(160),
        "chroot" => Some(161),
        "sync" => Some(162),
        "acct" => Some(163),
        "settimeofday" => Some(164),
        "mount" => Some(165),
        "umount2" => Some(166),
        "swapon" => Some(167),
        "swapoff" => Some(168),
        "reboot" => Some(169),
        "sethostname" => Some(170),
        "setdomainname" => Some(171),
        "iopl" => Some(172),
        "ioperm" => Some(173),
        "create_module" => Some(174),
        "init_module" => Some(175),
        "delete_module" => Some(176),
        "get_kernel_syms" => Some(177),
        "query_module" => Some(178),
        "quotactl" => Some(179),
        "nfsservctl" => Some(180),
        "getpmsg" => Some(181),
        "putpmsg" => Some(182),
        "afs_syscall" => Some(183),
        "tuxcall" => Some(184),
        "security" => Some(185),
        "gettid" => Some(186),
        "readahead" => Some(187),
        "setxattr" => Some(188),
        "lsetxattr" => Some(189),
        "fsetxattr" => Some(190),
        "getxattr" => Some(191),
        "lgetxattr" => Some(192),
        "fgetxattr" => Some(193),
        "listxattr" => Some(194),
        "llistxattr" => Some(195),
        "flistxattr" => Some(196),
        "removexattr" => Some(197),
        "lremovexattr" => Some(198),
        "fremovexattr" => Some(199),
        "tkill" => Some(200),
        "time" => Some(201),
        "futex" => Some(202),
        "sched_setaffinity" => Some(203),
        "sched_getaffinity" => Some(204),
        "set_thread_area" => Some(205),
        "io_setup" => Some(206),
        "io_destroy" => Some(207),
        "io_getevents" => Some(208),
        "io_submit" => Some(209),
        "io_cancel" => Some(210),
        "get_thread_area" => Some(211),
        "lookup_dcookie" => Some(212),
        "epoll_create" => Some(213),
        "epoll_ctl_old" => Some(214),
        "epoll_wait_old" => Some(215),
        "remap_file_pages" => Some(216),
        "getdents64" => Some(217),
        "set_tid_address" => Some(218),
        "restart_syscall" => Some(219),
        "semtimedop" => Some(220),
        "fadvise64" => Some(221),
        "timer_create" => Some(222),
        "timer_settime" => Some(223),
        "timer_gettime" => Some(224),
        "timer_getoverrun" => Some(225),
        "timer_delete" => Some(226),
        "clock_settime" => Some(227),
        "clock_gettime" => Some(228),
        "clock_getres" => Some(229),
        "clock_nanosleep" => Some(230),
        "exit_group" => Some(231),
        "epoll_wait" => Some(232),
        "epoll_ctl" => Some(233),
        "tgkill" => Some(234),
        "utimes" => Some(235),
        "vserver" => Some(236),
        "mbind" => Some(237),
        "set_mempolicy" => Some(238),
        "get_mempolicy" => Some(239),
        "mq_open" => Some(240),
        "mq_unlink" => Some(241),
        "mq_timedsend" => Some(242),
        "mq_timedreceive" => Some(243),
        "mq_notify" => Some(244),
        "mq_getsetattr" => Some(245),
        "kexec_load" => Some(246),
        "waitid" => Some(247),
        "add_key" => Some(248),
        "request_key" => Some(249),
        "keyctl" => Some(250),
        "ioprio_set" => Some(251),
        "ioprio_get" => Some(252),
        "inotify_init" => Some(253),
        "inotify_add_watch" => Some(254),
        "inotify_rm_watch" => Some(255),
        "migrate_pages" => Some(256),
        "openat" => Some(257),
        "mkdirat" => Some(258),
        "mknodat" => Some(259),
        "fchownat" => Some(260),
        "futimesat" => Some(261),
        "newfstatat" => Some(262),
        "unlinkat" => Some(263),
        "renameat" => Some(264),
        "linkat" => Some(265),
        "symlinkat" => Some(266),
        "readlinkat" => Some(267),
        "fchmodat" => Some(268),
        "faccessat" => Some(269),
        "pselect6" => Some(270),
        "ppoll" => Some(271),
        "unshare" => Some(272),
        "set_robust_list" => Some(273),
        "get_robust_list" => Some(274),
        "splice" => Some(275),
        "tee" => Some(276),
        "sync_file_range" => Some(277),
        "vmsplice" => Some(278),
        "move_pages" => Some(279),
        "utimensat" => Some(280),
        "epoll_pwait" => Some(281),
        "signalfd" => Some(282),
        "timerfd_create" => Some(283),
        "eventfd" => Some(284),
        "fallocate" => Some(285),
        "timerfd_settime" => Some(286),
        "timerfd_gettime" => Some(287),
        "accept4" => Some(288),
        "signalfd4" => Some(289),
        "eventfd2" => Some(290),
        "epoll_create1" => Some(291),
        "dup3" => Some(292),
        "pipe2" => Some(293),
        "inotify_init1" => Some(294),
        "preadv" => Some(295),
        "pwritev" => Some(296),
        "rt_tgsigqueueinfo" => Some(297),
        "perf_event_open" => Some(298),
        "recvmmsg" => Some(299),
        "fanotify_init" => Some(300),
        "fanotify_mark" => Some(301),
        "prlimit64" => Some(302),
        "name_to_handle_at" => Some(303),
        "open_by_handle_at" => Some(304),
        "clock_adjtime" => Some(305),
        "syncfs" => Some(306),
        "sendmmsg" => Some(307),
        "setns" => Some(308),
        "getcpu" => Some(309),
        "process_vm_readv" => Some(310),
        "process_vm_writev" => Some(311),
        "kcmp" => Some(312),
        "finit_module" => Some(313),
        "sched_setattr" => Some(314),
        "sched_getattr" => Some(315),
        "renameat2" => Some(316),
        "seccomp" => Some(317),
        "getrandom" => Some(318),
        "memfd_create" => Some(319),
        "kexec_file_load" => Some(320),
        "bpf" => Some(321),
        "execveat" => Some(322),
        "userfaultfd" => Some(323),
        "membarrier" => Some(324),
        "mlock2" => Some(325),
        "copy_file_range" => Some(326),
        "preadv2" => Some(327),
        "pwritev2" => Some(328),
        "pkey_mprotect" => Some(329),
        "pkey_alloc" => Some(330),
        "pkey_free" => Some(331),
        "statx" => Some(332),
        "io_pgetevents" => Some(333),
        "rseq" => Some(334),
        "uretprobe" => Some(335),
        "pidfd_send_signal" => Some(424),
        "io_uring_setup" => Some(425),
        "io_uring_enter" => Some(426),
        "io_uring_register" => Some(427),
        "open_tree" => Some(428),
        "move_mount" => Some(429),
        "fsopen" => Some(430),
        "fsconfig" => Some(431),
        "fsmount" => Some(432),
        "fspick" => Some(433),
        "pidfd_open" => Some(434),
        "clone3" => Some(435),
        "close_range" => Some(436),
        "openat2" => Some(437),
        "pidfd_getfd" => Some(438),
        "faccessat2" => Some(439),
        "process_madvise" => Some(440),
        "epoll_pwait2" => Some(441),
        "mount_setattr" => Some(442),
        "quotactl_fd" => Some(443),
        "landlock_create_ruleset" => Some(444),
        "landlock_add_rule" => Some(445),
        "landlock_restrict_self" => Some(446),
        "memfd_secret" => Some(447),
        "process_mrelease" => Some(448),
        "futex_waitv" => Some(449),
        "set_mempolicy_home_node" => Some(450),
        "cachestat" => Some(451),
        "fchmodat2" => Some(452),
        "map_shadow_stack" => Some(453),
        "futex_wake" => Some(454),
        "futex_wait" => Some(455),
        "futex_requeue" => Some(456),
        "statmount" => Some(457),
        "listmount" => Some(458),
        "lsm_get_self_attr" => Some(459),
        "lsm_set_self_attr" => Some(460),
        "lsm_list_modules" => Some(461),
        "mseal" => Some(462),
        _ => None,
    }
}

// ── Linux wire structures ────────────────────────────────────────────────────

/// Length of one field in `struct utsname`.
pub const LINUX_UTSNAME_FIELD_LEN: usize = 65;
/// Total size of `struct utsname` on x86_64 (6 NUL-terminated 65-byte fields).
pub const LINUX_UTSNAME_SIZE: usize = LINUX_UTSNAME_FIELD_LEN * 6;

/// Linux `struct utsname` (390 bytes).
#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, Immutable, PartialEq, Eq)]
#[repr(C)]
pub struct LinuxUtsName {
    pub sysname: [u8; LINUX_UTSNAME_FIELD_LEN],
    pub nodename: [u8; LINUX_UTSNAME_FIELD_LEN],
    pub release: [u8; LINUX_UTSNAME_FIELD_LEN],
    pub version: [u8; LINUX_UTSNAME_FIELD_LEN],
    pub machine: [u8; LINUX_UTSNAME_FIELD_LEN],
    pub domainname: [u8; LINUX_UTSNAME_FIELD_LEN],
}

impl LinuxUtsName {
    fn write_field(dst: &mut [u8; LINUX_UTSNAME_FIELD_LEN], src: &[u8]) {
        let n = core::cmp::min(src.len(), LINUX_UTSNAME_FIELD_LEN - 1);
        dst[..n].copy_from_slice(&src[..n]);
        // The remaining bytes stay zero from the struct initialization.
    }

    /// Builds a Linux-compatible utsname with the given fields.
    pub fn new(
        sysname: &[u8],
        nodename: &[u8],
        release: &[u8],
        version: &[u8],
        machine: &[u8],
        domainname: &[u8],
    ) -> Self {
        let mut uts = Self {
            sysname: [0; LINUX_UTSNAME_FIELD_LEN],
            nodename: [0; LINUX_UTSNAME_FIELD_LEN],
            release: [0; LINUX_UTSNAME_FIELD_LEN],
            version: [0; LINUX_UTSNAME_FIELD_LEN],
            machine: [0; LINUX_UTSNAME_FIELD_LEN],
            domainname: [0; LINUX_UTSNAME_FIELD_LEN],
        };
        Self::write_field(&mut uts.sysname, sysname);
        Self::write_field(&mut uts.nodename, nodename);
        Self::write_field(&mut uts.release, release);
        Self::write_field(&mut uts.version, version);
        Self::write_field(&mut uts.machine, machine);
        Self::write_field(&mut uts.domainname, domainname);
        uts
    }

    /// The Strat9 kernel default reported to Linux binaries.
    pub fn strat9_default(hostname: &[u8]) -> Self {
        Self::new(
            b"Linux",
            hostname,
            b"0.1.0",
            b"Strat9-OS",
            b"x86_64",
            b"localdomain",
        )
    }

    /// Wire bytes of the structure.
    pub fn wire_bytes(&self) -> &[u8] {
        IntoBytes::as_bytes(self)
    }
}

/// Linux x86_64 `struct stat` (144 bytes).
#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, Immutable, PartialEq, Eq)]
#[repr(C)]
pub struct LinuxStat {
    pub st_dev: u64,
    pub st_ino: u64,
    pub st_nlink: u64,
    pub st_mode: u32,
    pub st_uid: u32,
    pub st_gid: u32,
    pub __pad0: u32,
    pub st_rdev: u64,
    pub st_size: i64,
    pub st_blksize: i64,
    pub st_blocks: i64,
    pub st_atime: i64,
    pub st_atime_nsec: i64,
    pub st_mtime: i64,
    pub st_mtime_nsec: i64,
    pub st_ctime: i64,
    pub st_ctime_nsec: i64,
    pub __unused: [i64; 3],
}

impl LinuxStat {
    /// Converts a Strat9 [`FileStat`] into the Linux x86_64 layout.
    ///
    /// Strat9 already stores Linux-style `st_mode` (S_IF* + permission bits)
    /// and `TimeSpec` fields, so the conversion is a field-for-field copy with
    /// the Linux field order and padding.
    pub fn from_file_stat(st: &FileStat) -> Self {
        Self {
            st_dev: st.st_dev,
            st_ino: st.st_ino,
            st_nlink: u64::from(st.st_nlink.max(1)),
            st_mode: st.st_mode,
            st_uid: st.st_uid,
            st_gid: st.st_gid,
            __pad0: 0,
            st_rdev: st.st_rdev,
            st_size: st.st_size as i64,
            st_blksize: st.st_blksize as i64,
            st_blocks: st.st_blocks as i64,
            st_atime: st.st_atime.tv_sec,
            st_atime_nsec: st.st_atime.tv_nsec,
            st_mtime: st.st_mtime.tv_sec,
            st_mtime_nsec: st.st_mtime.tv_nsec,
            st_ctime: st.st_ctime.tv_sec,
            st_ctime_nsec: st.st_ctime.tv_nsec,
            __unused: [0; 3],
        }
    }

    /// Wire bytes of the structure.
    pub fn wire_bytes(&self) -> &[u8] {
        IntoBytes::as_bytes(self)
    }

    /// Size of the Linux x86_64 `struct stat`.
    pub const SIZE: usize = core::mem::size_of::<Self>();
}

const _: () = assert!(LinuxStat::SIZE == 144);
const _: () = assert!(LINUX_UTSNAME_SIZE == 390);

/// Linux `struct timeval` (16 bytes).
#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, Immutable, PartialEq, Eq)]
#[repr(C)]
pub struct LinuxTimeVal {
    pub tv_sec: i64,
    pub tv_usec: i64,
}

/// Flags accepted by `SYS_STATX` (Linux `AT_*` subset).
/// `fallocate(2)` mode flags (Linux x86_64).
pub const FALLOC_FL_KEEP_SIZE: u32 = 0x01;
pub const FALLOC_FL_PUNCH_HOLE: u32 = 0x02;
pub const FALLOC_FL_COLLAPSE_RANGE: u32 = 0x08;
pub const FALLOC_FL_ZERO_RANGE: u32 = 0x10;
pub const FALLOC_FL_INSERT_RANGE: u32 = 0x20;
pub const FALLOC_FL_UNSHARE_RANGE: u32 = 0x40;
/// `splice(2)`/`tee(2)` flags.
pub const SPLICE_F_MOVE: u32 = 0x01;
pub const SPLICE_F_NONBLOCK: u32 = 0x02;
pub const SPLICE_F_MORE: u32 = 0x04;
pub const SPLICE_F_GIFT: u32 = 0x08;

pub const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
pub const AT_EMPTY_PATH: u64 = 0x1000;
/// `stx_mask` bits: type/mode/nlink/uid/gid/atime/mtime/ctime/ino/size/blocks.
pub const STATX_BASIC_STATS: u32 = 0x0000_07ff;
/// `stx_mask` for `stx_btime` (not filled by this kernel).
pub const STATX_BTIME: u32 = 0x0000_0800;

/// Linux `struct statx_timestamp` (16 bytes).
#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, Immutable, PartialEq, Eq, Default)]
#[repr(C)]
pub struct LinuxStatxTimestamp {
    pub tv_sec: i64,
    pub tv_nsec: u32,
    pub __reserved: i32,
}

/// Linux `struct statx` (256 bytes on x86_64).
#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, Immutable, PartialEq, Eq)]
#[repr(C)]
pub struct LinuxStatx {
    pub stx_mask: u32,
    pub stx_blksize: u32,
    pub stx_attributes: u64,
    pub stx_nlink: u32,
    pub stx_uid: u32,
    pub stx_gid: u32,
    pub stx_mode: u16,
    pub __spare0: u16,
    pub stx_ino: u64,
    pub stx_size: u64,
    pub stx_blocks: u64,
    pub stx_attributes_mask: u64,
    pub stx_atime: LinuxStatxTimestamp,
    pub stx_btime: LinuxStatxTimestamp,
    pub stx_ctime: LinuxStatxTimestamp,
    pub stx_mtime: LinuxStatxTimestamp,
    pub stx_rdev_major: u32,
    pub stx_rdev_minor: u32,
    pub stx_dev_major: u32,
    pub stx_dev_minor: u32,
    pub stx_mnt_id: u64,
    pub stx_dio_mem_align: u32,
    pub stx_dio_offset_align: u32,
    pub stx_subvol: u64,
    pub stx_atomic_write_unit_min: u32,
    pub stx_atomic_write_unit_max: u32,
    pub stx_atomic_write_segments_max: u32,
    pub stx_atomic_write_unit_max_opt: u32,
    pub __spare2: [u32; 1],
    pub __spare2_pad: u32,
    pub __spare3: [u64; 8],
}

impl LinuxStatx {
    /// Size of the Linux x86_64 `struct statx`.
    pub const SIZE: usize = core::mem::size_of::<Self>();

    /// Build a statx record from a Strat9 [`FileStat`], filling the basic
    /// fields this kernel tracks.
    pub fn from_file_stat(st: &FileStat) -> Self {
        let stat = LinuxStat::from_file_stat(st);
        Self {
            stx_mask: STATX_BASIC_STATS,
            stx_blksize: stat.st_blksize as u32,
            stx_attributes: 0,
            stx_nlink: stat.st_nlink as u32,
            stx_uid: stat.st_uid,
            stx_gid: stat.st_gid,
            stx_mode: stat.st_mode as u16,
            __spare0: 0,
            stx_ino: stat.st_ino,
            stx_size: stat.st_size as u64,
            stx_blocks: stat.st_blocks as u64,
            stx_attributes_mask: 0,
            stx_atime: LinuxStatxTimestamp {
                tv_sec: stat.st_atime,
                tv_nsec: stat.st_atime_nsec as u32,
                __reserved: 0,
            },
            stx_btime: LinuxStatxTimestamp::default(),
            stx_ctime: LinuxStatxTimestamp {
                tv_sec: stat.st_ctime,
                tv_nsec: stat.st_ctime_nsec as u32,
                __reserved: 0,
            },
            stx_mtime: LinuxStatxTimestamp {
                tv_sec: stat.st_mtime,
                tv_nsec: stat.st_mtime_nsec as u32,
                __reserved: 0,
            },
            stx_rdev_major: dev_major(stat.st_rdev),
            stx_rdev_minor: dev_minor(stat.st_rdev),
            stx_dev_major: dev_major(stat.st_dev),
            stx_dev_minor: dev_minor(stat.st_dev),
            stx_mnt_id: 0,
            stx_dio_mem_align: 0,
            stx_dio_offset_align: 0,
            stx_subvol: 0,
            stx_atomic_write_unit_min: 0,
            stx_atomic_write_unit_max: 0,
            stx_atomic_write_segments_max: 0,
            stx_atomic_write_unit_max_opt: 0,
            __spare2: [0],
            __spare2_pad: 0,
            __spare3: [0; 8],
        }
    }

    /// Wire bytes of the structure.
    pub fn wire_bytes(&self) -> &[u8] {
        IntoBytes::as_bytes(self)
    }
}

/// Linux `new_encode_dev` major component.
fn dev_major(dev: u64) -> u32 {
    (((dev >> 8) & 0xfff) | ((dev >> 32) & 0xffff_f000)) as u32
}

/// Linux `new_encode_dev` minor component.
fn dev_minor(dev: u64) -> u32 {
    ((dev & 0xff) | ((dev >> 12) & 0xffff_ff00)) as u32
}

const _: () = assert!(LinuxStatx::SIZE == 256);

/// Linux `struct open_how` (24 bytes) for `SYS_OPENAT2`.
#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, Immutable, PartialEq, Eq)]
#[repr(C)]
pub struct LinuxOpenHow {
    pub flags: u64,
    pub mode: u64,
    pub resolve: u64,
}
pub const LINUX_OPEN_HOW_SIZE: usize = core::mem::size_of::<LinuxOpenHow>();
const _: () = assert!(LINUX_OPEN_HOW_SIZE == 24);
/// `RESOLVE_*` flags understood by Linux `openat2`.
pub const RESOLVE_NO_XDEV: u64 = 0x01;
pub const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
pub const RESOLVE_NO_SYMLINKS: u64 = 0x04;
pub const RESOLVE_BENEATH: u64 = 0x08;
pub const RESOLVE_IN_ROOT: u64 = 0x10;
pub const RESOLVE_CACHED: u64 = 0x20;

/// Linux `struct clone_args` (88 bytes) for `SYS_CLONE3`.
#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, Immutable, PartialEq, Eq, Default)]
#[repr(C)]
pub struct LinuxCloneArgs {
    pub flags: u64,
    pub pidfd: u64,
    pub child_tid: u64,
    pub parent_tid: u64,
    pub exit_signal: u64,
    pub stack: u64,
    pub stack_size: u64,
    pub tls: u64,
    pub set_tid: u64,
    pub set_tid_size: u64,
    pub cgroup: u64,
}
pub const LINUX_CLONE_ARGS_SIZE: usize = core::mem::size_of::<LinuxCloneArgs>();
const _: () = assert!(LINUX_CLONE_ARGS_SIZE == 88);
/// Minimum `clone3` size accepted by Linux (`CLONE_ARGS_SIZE_VER0`).
pub const LINUX_CLONE_ARGS_SIZE_VER0: usize = 64;

/// Linux clone flags shared with `clone`/`clone3`.
pub const CLONE_VM: u64 = 0x0000_0100;
pub const CLONE_FS: u64 = 0x0000_0200;
pub const CLONE_FILES: u64 = 0x0000_0400;
pub const CLONE_SIGHAND: u64 = 0x0000_0800;
pub const CLONE_PIDFD: u64 = 0x0000_1000;
pub const CLONE_PTRACE: u64 = 0x0000_2000;
pub const CLONE_VFORK: u64 = 0x0000_4000;
pub const CLONE_PARENT: u64 = 0x0000_8000;
pub const CLONE_THREAD: u64 = 0x0001_0000;
pub const CLONE_NEWNS: u64 = 0x0002_0000;
pub const CLONE_SYSVSEM: u64 = 0x0004_0000;
pub const CLONE_SETTLS: u64 = 0x0008_0000;
pub const CLONE_PARENT_SETTID: u64 = 0x0010_0000;
pub const CLONE_CHILD_CLEARTID: u64 = 0x0020_0000;
pub const CLONE_DETACHED: u64 = 0x0040_0000;
pub const CLONE_UNTRACED: u64 = 0x0080_0000;
pub const CLONE_CHILD_SETTID: u64 = 0x0100_0000;
pub const CLONE_NEWCGROUP: u64 = 0x0200_0000;
pub const CLONE_NEWUTS: u64 = 0x0400_0000;
pub const CLONE_NEWIPC: u64 = 0x0800_0000;
pub const CLONE_NEWUSER: u64 = 0x1000_0000;
pub const CLONE_NEWPID: u64 = 0x2000_0000;
pub const CLONE_NEWNET: u64 = 0x4000_0000;
pub const CLONE_IO: u64 = 0x8000_0000;

/// Linux `struct rseq` registration size (32 bytes).
pub const LINUX_RSEQ_SIZE: usize = 32;

/// Linux `struct linux_dirent64` fixed header length before `d_name`.
pub const LINUX_DIRENT64_HEADER_LEN: usize = 19;

/// Rounded length of a `linux_dirent64` entry carrying `name_len` bytes.
pub fn dirent64_reclen(name_len: usize) -> usize {
    // d_ino(8) + d_off(8) + d_reclen(2) + d_type(1) + name + NUL, 8-byte aligned.
    (LINUX_DIRENT64_HEADER_LEN + name_len + 1 + 7) & !7
}

/// Encodes one `linux_dirent64` entry into `out` and returns its length.
///
/// The caller must supply a buffer of at least [`dirent64_reclen`]`(name.len())`
/// bytes. Returns `None` when the name is empty/too long or the buffer is too
/// small.
pub fn write_dirent64(
    out: &mut [u8],
    ino: u64,
    off: i64,
    file_type: u8,
    name: &[u8],
) -> Option<usize> {
    if name.is_empty() || name.len() > 255 {
        return None;
    }
    let reclen = dirent64_reclen(name.len());
    if out.len() < reclen {
        return None;
    }
    out[..reclen].fill(0);
    out[0..8].copy_from_slice(&ino.to_le_bytes());
    out[8..16].copy_from_slice(&off.to_le_bytes());
    out[16..18].copy_from_slice(&(reclen as u16).to_le_bytes());
    out[18] = file_type;
    out[19..19 + name.len()].copy_from_slice(name);
    Some(reclen)
}

// ── Sockets (AF_INET) ────────────────────────────────────────────────────────

/// Linux `struct sockaddr_in` (16 bytes on x86_64).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SockAddrIn {
    /// Address family (`AF_INET` = 2).
    pub family: u16,
    /// Port in host byte order (wire is big-endian).
    pub port: u16,
    /// IPv4 address bytes.
    pub addr: [u8; 4],
}

impl SockAddrIn {
    /// Parses a userspace `sockaddr_in`; returns `None` for a short buffer or
    /// a family other than `AF_INET`.
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 16 {
            return None;
        }
        let family = u16::from_le_bytes([bytes[0], bytes[1]]);
        if family != 2 {
            return None;
        }
        let port = u16::from_be_bytes([bytes[2], bytes[3]]);
        Some(Self {
            family,
            port,
            addr: [bytes[4], bytes[5], bytes[6], bytes[7]],
        })
    }

    /// Encodes the wire representation.
    pub fn to_bytes(&self) -> [u8; 16] {
        let mut raw = [0u8; 16];
        raw[0..2].copy_from_slice(&self.family.to_ne_bytes());
        raw[2..4].copy_from_slice(&self.port.to_be_bytes());
        raw[4..8].copy_from_slice(&self.addr);
        raw
    }
}

/// `AF_UNIX` address family value and maximum `sockaddr_un` length.
pub const AF_UNIX_FAMILY: u16 = 1;
/// Maximum byte length of a Linux `struct sockaddr_un` on x86_64.
pub const SOCKADDR_UN_MAX_LEN: usize = 110;
/// `SOL_SOCKET` control-message level.
pub const SOL_SOCKET_LEVEL: u32 = 1;
/// `SCM_RIGHTS` control-message type.
pub const SCM_RIGHTS_TYPE: u32 = 1;
/// `SCM_CREDENTIALS` control-message type.
pub const SCM_CREDENTIALS_TYPE: u32 = 2;
/// `SCM_SECURITY` control-message type.
pub const SCM_SECURITY_TYPE: u32 = 3;
/// `SO_PASSCRED` socket option (level `SOL_SOCKET`).
pub const SO_PASSCRED: u64 = 16;
/// `SO_PEERCRED` socket option (level `SOL_SOCKET`).
pub const SO_PEERCRED: u64 = 17;
/// `SO_PEERSEC` socket option (level `SOL_SOCKET`).
pub const SO_PEERSEC: u64 = 31;
/// `SO_PASSSEC` socket option (level `SOL_SOCKET`).
pub const SO_PASSSEC: u64 = 34;
/// Truncated ancillary-data flag.
pub const MSG_CTRUNC_FLAG: u32 = 0x08;

/// Parses a Linux `sockaddr_un`. Returns `(abstract_name, path_bytes)` where
/// the abstract name is non-empty for the leading-NUL namespace.
pub fn parse_sockaddr_un(raw: &[u8]) -> Option<(bool, &str)> {
    if raw.len() < 2 {
        return None;
    }
    if u16::from_le_bytes([raw[0], raw[1]]) != AF_UNIX_FAMILY {
        return None;
    }
    let bytes = &raw[2..];
    let (is_abstract, rest) = if bytes.first() == Some(&0) {
        (true, &bytes[1..])
    } else {
        (false, bytes)
    };
    let end = rest.iter().position(|b| *b == 0).unwrap_or(rest.len());
    if end == 0 {
        return None;
    }
    let name = core::str::from_utf8(&rest[..end]).ok()?;
    Some((is_abstract, name))
}

/// Encodes an `AF_UNIX` address into `out`, returning the address length.
/// A leading NUL in `path` denotes an abstract address.
pub fn encode_sockaddr_un(path: &str, out: &mut [u8]) -> Option<usize> {
    if out.len() < 2 {
        return None;
    }
    let bytes = path.as_bytes();
    let (is_abstract, name) = if bytes.first() == Some(&0) {
        (true, &bytes[1..])
    } else {
        (false, bytes)
    };
    let max = core::cmp::min(out.len(), SOCKADDR_UN_MAX_LEN);
    if name.is_empty() || max < 3 + name.len() {
        return None;
    }
    out[0..2].copy_from_slice(&AF_UNIX_FAMILY.to_le_bytes());
    if is_abstract {
        out[2] = 0;
        out[3..3 + name.len()].copy_from_slice(name);
    } else {
        out[2..2 + name.len()].copy_from_slice(name);
        out[2 + name.len()] = 0;
    }
    Some(3 + name.len())
}

/// Extracts `SCM_RIGHTS` file descriptors from a control-message buffer into
/// `out`. Returns the number written, or `None` for malformed/truncated data.
pub fn parse_scm_rights(raw: &[u8], out: &mut [i32]) -> Option<usize> {
    let mut count = 0usize;
    let mut offset = 0usize;
    while offset + 16 <= raw.len() {
        let cmsg_len = u64::from_le_bytes([
            raw[offset],
            raw[offset + 1],
            raw[offset + 2],
            raw[offset + 3],
            raw[offset + 4],
            raw[offset + 5],
            raw[offset + 6],
            raw[offset + 7],
        ]) as usize;
        if cmsg_len < 16 || offset.checked_add(cmsg_len)? > raw.len() {
            return None;
        }
        let level = u32::from_le_bytes([
            raw[offset + 8],
            raw[offset + 9],
            raw[offset + 10],
            raw[offset + 11],
        ]);
        let typ = u32::from_le_bytes([
            raw[offset + 12],
            raw[offset + 13],
            raw[offset + 14],
            raw[offset + 15],
        ]);
        if level == SOL_SOCKET_LEVEL && typ == SCM_RIGHTS_TYPE {
            let data = &raw[offset + 16..offset + cmsg_len];
            if data.len() % 4 != 0 {
                return None;
            }
            for chunk in data.chunks_exact(4) {
                let fd = i32::from_ne_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                if fd < 0 || count >= out.len() {
                    return None;
                }
                out[count] = fd;
                count += 1;
            }
        }
        let aligned = (cmsg_len + 7) & !7;
        offset = offset.checked_add(aligned)?;
    }
    Some(count)
}

/// Encodes one `SCM_RIGHTS` control message into `out`, returning its aligned
/// byte length.
pub fn encode_scm_rights(fds: &[i32], out: &mut [u8]) -> Option<usize> {
    if fds.is_empty() {
        return Some(0);
    }
    let cmsg_len = 16usize.checked_add(fds.len().checked_mul(4)?)?;
    let aligned = (cmsg_len + 7) & !7;
    if out.len() < aligned {
        return None;
    }
    out[..aligned].fill(0);
    out[0..8].copy_from_slice(&(cmsg_len as u64).to_le_bytes());
    out[8..12].copy_from_slice(&SOL_SOCKET_LEVEL.to_le_bytes());
    out[12..16].copy_from_slice(&SCM_RIGHTS_TYPE.to_le_bytes());
    for (index, fd) in fds.iter().enumerate() {
        let off = 16 + index * 4;
        out[off..off + 4].copy_from_slice(&fd.to_ne_bytes());
    }
    Some(aligned)
}

/// Decodes a Linux `struct timespec` timeout (`tv_sec`, `tv_nsec`) into
/// nanoseconds, rejecting negative or out-of-range fields.
pub fn parse_timespec_ns(raw: &[u8]) -> Option<u64> {
    if raw.len() != 16 {
        return None;
    }
    let sec = i64::from_le_bytes([
        raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
    ]);
    let nsec = i64::from_le_bytes([
        raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
    ]);
    if sec < 0 || nsec < 0 || nsec >= 1_000_000_000 {
        return None;
    }
    Some(
        (sec as u64)
            .saturating_mul(1_000_000_000)
            .saturating_add(nsec as u64),
    )
}

/// `struct ucred` carried by `SCM_CREDENTIALS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScmCredentials {
    pub pid: i32,
    pub uid: u32,
    pub gid: u32,
}

/// Parses all supported control messages (`SCM_RIGHTS`, `SCM_CREDENTIALS`
/// and `SCM_SECURITY`) in one pass. The security payload has its optional
/// trailing NUL stripped. Returns `None` for malformed buffers.
pub fn parse_scm_control_with_security<'a>(
    raw: &'a [u8],
    fds_out: &mut [i32],
) -> Option<(usize, Option<ScmCredentials>, Option<&'a [u8]>)> {
    let mut count = 0usize;
    let mut creds: Option<ScmCredentials> = None;
    let mut security: Option<&'a [u8]> = None;
    let mut offset = 0usize;
    while offset + 16 <= raw.len() {
        let cmsg_len = u64::from_le_bytes([
            raw[offset],
            raw[offset + 1],
            raw[offset + 2],
            raw[offset + 3],
            raw[offset + 4],
            raw[offset + 5],
            raw[offset + 6],
            raw[offset + 7],
        ]) as usize;
        if cmsg_len < 16 || offset.checked_add(cmsg_len)? > raw.len() {
            return None;
        }
        let level = u32::from_le_bytes([
            raw[offset + 8],
            raw[offset + 9],
            raw[offset + 10],
            raw[offset + 11],
        ]);
        let typ = u32::from_le_bytes([
            raw[offset + 12],
            raw[offset + 13],
            raw[offset + 14],
            raw[offset + 15],
        ]);
        if level == SOL_SOCKET_LEVEL {
            let data = &raw[offset + 16..offset + cmsg_len];
            if typ == SCM_RIGHTS_TYPE {
                if data.len() % 4 != 0 {
                    return None;
                }
                for chunk in data.chunks_exact(4) {
                    let fd = i32::from_ne_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                    if fd < 0 || count >= fds_out.len() {
                        return None;
                    }
                    fds_out[count] = fd;
                    count += 1;
                }
            } else if typ == SCM_CREDENTIALS_TYPE {
                if data.len() != 12 {
                    return None;
                }
                let pid = i32::from_le_bytes([data[0], data[1], data[2], data[3]]);
                let uid = u32::from_le_bytes([data[4], data[5], data[6], data[7]]);
                let gid = u32::from_le_bytes([data[8], data[9], data[10], data[11]]);
                creds = Some(ScmCredentials { pid, uid, gid });
            } else if typ == SCM_SECURITY_TYPE {
                let trimmed = if data.last() == Some(&0) {
                    &data[..data.len() - 1]
                } else {
                    data
                };
                security = Some(trimmed);
            }
        }
        let aligned = (cmsg_len + 7) & !7;
        offset = offset.checked_add(aligned)?;
    }
    Some((count, creds, security))
}

/// Backwards-compatible parser returning only `SCM_RIGHTS`/`SCM_CREDENTIALS`.
pub fn parse_scm_control(
    raw: &[u8],
    fds_out: &mut [i32],
) -> Option<(usize, Option<ScmCredentials>)> {
    let (count, creds, _) = parse_scm_control_with_security(raw, fds_out)?;
    Some((count, creds))
}

/// Encodes one `SCM_SECURITY` string control message (NUL-terminated payload).
pub fn encode_scm_security(label: &str, out: &mut [u8]) -> Option<usize> {
    let payload_len = label.len().checked_add(1)?;
    let cmsg_len = 16usize.checked_add(payload_len)?;
    let aligned = (cmsg_len + 7) & !7;
    if out.len() < aligned {
        return None;
    }
    out[..aligned].fill(0);
    out[0..8].copy_from_slice(&(cmsg_len as u64).to_le_bytes());
    out[8..12].copy_from_slice(&SOL_SOCKET_LEVEL.to_le_bytes());
    out[12..16].copy_from_slice(&SCM_SECURITY_TYPE.to_le_bytes());
    out[16..16 + label.len()].copy_from_slice(label.as_bytes());
    out[16 + label.len()] = 0;
    Some(aligned)
}

/// Copies a NUL-terminated `SO_PEERSEC` context into `out`, returning the
/// required byte length including the trailing NUL.
pub fn encode_peersec_context(label: &str, out: &mut [u8]) -> Option<usize> {
    let required = label.len().checked_add(1)?;
    if out.len() < required {
        return None;
    }
    out[..label.len()].copy_from_slice(label.as_bytes());
    out[label.len()] = 0;
    Some(required)
}

/// Encodes one `SCM_CREDENTIALS` control message into `out`, returning its
/// aligned byte length (32).
pub fn encode_scm_credentials(cred: &ScmCredentials, out: &mut [u8]) -> Option<usize> {
    let cmsg_len = 16usize + 12;
    let aligned = (cmsg_len + 7) & !7;
    if out.len() < aligned {
        return None;
    }
    out[..aligned].fill(0);
    out[0..8].copy_from_slice(&(cmsg_len as u64).to_le_bytes());
    out[8..12].copy_from_slice(&SOL_SOCKET_LEVEL.to_le_bytes());
    out[12..16].copy_from_slice(&SCM_CREDENTIALS_TYPE.to_le_bytes());
    out[16..20].copy_from_slice(&cred.pid.to_le_bytes());
    out[20..24].copy_from_slice(&cred.uid.to_le_bytes());
    out[24..28].copy_from_slice(&cred.gid.to_le_bytes());
    Some(aligned)
}

/// Allocation-free formatter for `/net` VFS paths used by the Linux socket
/// layer. The kernel and the host tests share this exact formatting.
#[derive(Clone, Copy)]
pub struct LinuxNetPath {
    buf: [u8; 96],
    len: usize,
}

impl LinuxNetPath {
    fn new() -> Self {
        Self {
            buf: [0; 96],
            len: 0,
        }
    }

    fn push(&mut self, text: &str) -> Option<()> {
        let bytes = text.as_bytes();
        if self.len + bytes.len() > self.buf.len() {
            return None;
        }
        self.buf[self.len..self.len + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len();
        Some(())
    }

    fn push_u16(&mut self, value: u16) -> Option<()> {
        let mut digits = [0u8; 5];
        let mut v = value;
        let mut n = 0;
        loop {
            digits[n] = b'0' + (v % 10) as u8;
            n += 1;
            v /= 10;
            if v == 0 {
                break;
            }
        }
        let mut out = [0u8; 5];
        let mut i = 0;
        while n > 0 {
            n -= 1;
            out[i] = digits[n];
            i += 1;
        }
        self.push(core::str::from_utf8(&out[..i]).ok()?)
    }

    fn push_u64(&mut self, value: u64) -> Option<()> {
        let mut digits = [0u8; 20];
        let mut v = value;
        let mut n = 0;
        loop {
            digits[n] = b'0' + (v % 10) as u8;
            n += 1;
            v /= 10;
            if v == 0 {
                break;
            }
        }
        let mut out = [0u8; 20];
        let mut i = 0;
        while n > 0 {
            n -= 1;
            out[i] = digits[n];
            i += 1;
        }
        self.push(core::str::from_utf8(&out[..i]).ok()?)
    }

    fn push_ipv4(&mut self, addr: [u8; 4]) -> Option<()> {
        for (i, octet) in addr.iter().enumerate() {
            self.push_u16(u16::from(*octet))?;
            if i != 3 {
                self.push(".")?;
            }
        }
        Some(())
    }

    /// `/net/tcp/connect/<ip>/<port>[/<local_port>]` (`local_port == 0`
    /// omits the optional trailing component).
    pub fn tcp_connect(addr: [u8; 4], port: u16, local_port: u16) -> Option<Self> {
        let mut path = Self::new();
        path.push("/net/tcp/connect/")?;
        path.push_ipv4(addr)?;
        path.push("/")?;
        path.push_u16(port)?;
        if local_port != 0 {
            path.push("/")?;
            path.push_u16(local_port)?;
        }
        Some(path)
    }

    /// `/net/tcp/accept/<port>`
    pub fn tcp_accept(port: u16) -> Option<Self> {
        let mut path = Self::new();
        path.push("/net/tcp/accept/")?;
        path.push_u16(port)?;
        Some(path)
    }

    /// `/net/tcp/adopt/<fid>`
    pub fn tcp_adopt(fid: u64) -> Option<Self> {
        let mut path = Self::new();
        path.push("/net/tcp/adopt/")?;
        path.push_u64(fid)?;
        Some(path)
    }

    /// `/net/udp/bind/<port>`
    pub fn udp_bind(port: u16) -> Option<Self> {
        let mut path = Self::new();
        path.push("/net/udp/bind/")?;
        path.push_u16(port)?;
        Some(path)
    }

    /// `/net/udp/connect/<ip>/<port>`
    pub fn udp_connect(addr: [u8; 4], port: u16) -> Option<Self> {
        let mut path = Self::new();
        path.push("/net/udp/connect/")?;
        path.push_ipv4(addr)?;
        path.push("/")?;
        path.push_u16(port)?;
        Some(path)
    }

    /// `/net/udp/send/<ip>/<port>`
    pub fn udp_send(addr: [u8; 4], port: u16) -> Option<Self> {
        let mut path = Self::new();
        path.push("/net/udp/send/")?;
        path.push_ipv4(addr)?;
        path.push("/")?;
        path.push_u16(port)?;
        Some(path)
    }

    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }
}

impl core::fmt::Debug for LinuxNetPath {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("LinuxNetPath").field(&self.as_str()).finish()
    }
}

// ── /net/tcp/connections parser ──────────────────────────────────────────────

/// TCP state reported by `/net/tcp/connections`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpConnState {
    Closed,
    Listen,
    SynSent,
    SynReceived,
    Established,
    FinWait1,
    FinWait2,
    CloseWait,
    Closing,
    LastAck,
    TimeWait,
    Unknown,
}

/// One parsed line of `/net/tcp/connections`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpConnectionInfo {
    pub fid: u64,
    pub local_addr: [u8; 4],
    pub local_port: u16,
    pub remote_addr: [u8; 4],
    pub remote_port: u16,
    pub state: TcpConnState,
}

fn parse_tcp_state(name: &str) -> TcpConnState {
    match name {
        "CLOSED" => TcpConnState::Closed,
        "LISTEN" => TcpConnState::Listen,
        "SYN-SENT" => TcpConnState::SynSent,
        "SYN-RECEIVED" => TcpConnState::SynReceived,
        "ESTABLISHED" => TcpConnState::Established,
        "FIN-WAIT-1" => TcpConnState::FinWait1,
        "FIN-WAIT-2" => TcpConnState::FinWait2,
        "CLOSE-WAIT" => TcpConnState::CloseWait,
        "CLOSING" => TcpConnState::Closing,
        "LAST-ACK" => TcpConnState::LastAck,
        "TIME-WAIT" => TcpConnState::TimeWait,
        _ => TcpConnState::Unknown,
    }
}

/// Parses `a.b.c.d:port` (as printed by strate-net).
pub fn parse_ipv4_port(token: &str) -> Option<([u8; 4], u16)> {
    let (addr, port) = token.split_once(':')?;
    let mut octets = [0u8; 4];
    let mut parts = addr.split('.');
    for octet in &mut octets {
        *octet = parts.next()?.parse::<u8>().ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    let port = port.parse::<u16>().ok()?;
    Some((octets, port))
}

/// Parses one `/net/tcp/connections` line:
/// `fid=<n> local=<ip:port> remote=<ip:port> state=<NAME>` or the
/// `local_port=<n>` variant used before endpoints are known.
pub fn parse_tcp_connection_line(line: &str) -> Option<TcpConnectionInfo> {
    let mut fid = 0u64;
    let mut has_fid = false;
    let mut local: Option<([u8; 4], u16)> = None;
    let mut local_port = 0u16;
    let mut remote: Option<([u8; 4], u16)> = None;
    let mut state = TcpConnState::Unknown;
    for token in line.split_whitespace() {
        if let Some(value) = token.strip_prefix("fid=") {
            fid = value.parse().ok()?;
            has_fid = true;
        } else if let Some(value) = token.strip_prefix("local=") {
            local = parse_ipv4_port(value);
        } else if let Some(value) = token.strip_prefix("local_port=") {
            local_port = value.parse().ok()?;
        } else if let Some(value) = token.strip_prefix("remote=") {
            remote = parse_ipv4_port(value);
        } else if let Some(value) = token.strip_prefix("state=") {
            state = parse_tcp_state(value);
        }
    }
    if !has_fid {
        return None;
    }
    let (local_addr, local_port) = match local {
        Some((addr, port)) => (addr, port),
        None => ([0; 4], local_port),
    };
    let (remote_addr, remote_port) = remote.unwrap_or(([0; 4], 0));
    Some(TcpConnectionInfo {
        fid,
        local_addr,
        local_port,
        remote_addr,
        remote_port,
        state,
    })
}

// ── Seccomp classic BPF ─────────────────────────────────────────────────────
/// `AUDIT_ARCH_X86_64` value carried in `struct seccomp_data::arch`.
pub const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
/// `prctl(PR_SET_SECCOMP, ...)` modes.
pub const SECCOMP_MODE_STRICT: u64 = 1;
pub const SECCOMP_MODE_FILTER: u64 = 2;
/// `prctl` options used by seccomp loading.
pub const PR_GET_SECCOMP: u64 = 21;
pub const PR_SET_SECCOMP: u64 = 22;
pub const PR_SET_NO_NEW_PRIVS: u64 = 38;
pub const PR_GET_NO_NEW_PRIVS: u64 = 39;
/// `seccomp(2)` operations.
pub const SECCOMP_SET_MODE_STRICT: u64 = 0;
pub const SECCOMP_SET_MODE_FILTER: u64 = 1;
pub const SECCOMP_GET_ACTION_AVAIL: u64 = 2;
pub const SECCOMP_GET_NOTIF_SIZES: u64 = 3;
/// `SECCOMP_SET_MODE_FILTER` flags.
pub const SECCOMP_FILTER_FLAG_TSYNC: u64 = 1;
pub const SECCOMP_FILTER_FLAG_LOG: u64 = 2;
pub const SECCOMP_FILTER_FLAG_NEW_LISTENER: u64 = 8;
/// Maximum number of classic BPF instructions in one filter.
pub const SECCOMP_FILTER_MAX_INSNS: usize = 4096;
/// Size of one `struct sock_filter` instruction on x86_64.
pub const SECCOMP_FILTER_INSN_SIZE: usize = 8;
/// Size of `struct sock_fprog` on x86_64 (`u16 len`, padding, `u64 filter`).
pub const SOCK_FPROG_SIZE: usize = 16;
/// Offset of the filter pointer inside `struct sock_fprog`.
pub const SOCK_FPROG_FILTER_OFFSET: usize = 8;
/// Size of `struct seccomp_data` on x86_64.
pub const SECCOMP_DATA_SIZE: usize = 64;
/// Number of scratch words in classic BPF.
pub const SECCOMP_BPF_MEMWORDS: usize = 16;
/// Seccomp return values (`SECCOMP_RET_*`).
pub const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
pub const SECCOMP_RET_KILL_THREAD: u32 = 0x0000_0000;
pub const SECCOMP_RET_TRAP: u32 = 0x0003_0000;
pub const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
pub const SECCOMP_RET_USER_NOTIF: u32 = 0x7FC0_0000;
pub const SECCOMP_RET_TRACE: u32 = 0x7FF0_0000;
pub const SECCOMP_RET_LOG: u32 = 0x7FFC_0000;
pub const SECCOMP_RET_ALLOW: u32 = 0x7FFF_0000;
pub const SECCOMP_RET_ACTION_FULL: u32 = 0xFFFF_0000;
pub const SECCOMP_RET_DATA: u32 = 0x0000_FFFF;

/// `ioctl(2)` requests used on a seccomp user-notification listener fd.
pub const SECCOMP_IOCTL_NOTIF_RECV: u64 = 0xC050_2100;
pub const SECCOMP_IOCTL_NOTIF_SEND: u64 = 0xC018_2101;
pub const SECCOMP_IOCTL_NOTIF_ID_VALID: u64 = 0x4008_2102;
pub const SECCOMP_IOCTL_NOTIF_ADDFD: u64 = 0x4018_2103;
/// `seccomp_notif_resp.flags`: continue the syscall instead of returning a value.
pub const SECCOMP_USER_NOTIF_FLAG_CONTINUE: u32 = 1;
/// `seccomp_notif_addfd.flags` values.
pub const SECCOMP_ADDFD_FLAG_SETFD: u32 = 1 << 0;
pub const SECCOMP_ADDFD_FLAG_SEND: u32 = 1 << 1;
/// Wire sizes of the seccomp user-notification structures.
pub const SECCOMP_NOTIF_SIZE: usize = 80;
pub const SECCOMP_NOTIF_RESP_SIZE: usize = 24;
pub const SECCOMP_NOTIF_ADDFD_SIZE: usize = 24;
pub const SECCOMP_NOTIF_SIZES_SIZE: usize = 6;

/// One decoded classic BPF instruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BpfInsn {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

/// Linux `struct seccomp_data` passed to seccomp BPF programs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeccompData {
    pub nr: i32,
    pub arch: u32,
    pub instruction_pointer: u64,
    pub args: [u64; 6],
}

impl SeccompData {
    /// Serializes the structure in little-endian wire order.
    pub fn to_bytes(self) -> [u8; SECCOMP_DATA_SIZE] {
        let mut out = [0u8; SECCOMP_DATA_SIZE];
        out[0..4].copy_from_slice(&self.nr.to_le_bytes());
        out[4..8].copy_from_slice(&self.arch.to_le_bytes());
        out[8..16].copy_from_slice(&self.instruction_pointer.to_le_bytes());
        for i in 0..6 {
            let off = 16 + i * 8;
            out[off..off + 8].copy_from_slice(&self.args[i].to_le_bytes());
        }
        out
    }

    /// Decodes a little-endian wire `seccomp_data`.
    pub fn from_bytes(raw: &[u8]) -> Option<Self> {
        if raw.len() < SECCOMP_DATA_SIZE {
            return None;
        }
        let mut args = [0u64; 6];
        for i in 0..6 {
            let off = 16 + i * 8;
            args[i] = u64::from_le_bytes(raw[off..off + 8].try_into().ok()?);
        }
        Some(Self {
            nr: i32::from_le_bytes(raw[0..4].try_into().ok()?),
            arch: u32::from_le_bytes(raw[4..8].try_into().ok()?),
            instruction_pointer: u64::from_le_bytes(raw[8..16].try_into().ok()?),
            args,
        })
    }
}

/// Linux `struct seccomp_notif` (80 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeccompNotif {
    pub id: u64,
    pub pid: u32,
    pub flags: u32,
    pub data: SeccompData,
}

impl SeccompNotif {
    pub const SIZE: usize = SECCOMP_NOTIF_SIZE;

    pub fn to_bytes(&self) -> [u8; SECCOMP_NOTIF_SIZE] {
        let mut out = [0u8; SECCOMP_NOTIF_SIZE];
        out[0..8].copy_from_slice(&self.id.to_le_bytes());
        out[8..12].copy_from_slice(&self.pid.to_le_bytes());
        out[12..16].copy_from_slice(&self.flags.to_le_bytes());
        out[16..80].copy_from_slice(&self.data.to_bytes());
        out
    }

    pub fn from_bytes(raw: &[u8]) -> Option<Self> {
        if raw.len() < SECCOMP_NOTIF_SIZE {
            return None;
        }
        let data = SeccompData::from_bytes(&raw[16..80])?;
        Some(Self {
            id: u64::from_le_bytes(raw[0..8].try_into().ok()?),
            pid: u32::from_le_bytes(raw[8..12].try_into().ok()?),
            flags: u32::from_le_bytes(raw[12..16].try_into().ok()?),
            data,
        })
    }
}

/// Linux `struct seccomp_notif_resp` (24 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeccompNotifResp {
    pub id: u64,
    pub val: i64,
    pub error: i32,
    pub flags: u32,
}

impl SeccompNotifResp {
    pub const SIZE: usize = SECCOMP_NOTIF_RESP_SIZE;

    pub fn to_bytes(&self) -> [u8; SECCOMP_NOTIF_RESP_SIZE] {
        let mut out = [0u8; SECCOMP_NOTIF_RESP_SIZE];
        out[0..8].copy_from_slice(&self.id.to_le_bytes());
        out[8..16].copy_from_slice(&self.val.to_le_bytes());
        out[16..20].copy_from_slice(&self.error.to_le_bytes());
        out[20..24].copy_from_slice(&self.flags.to_le_bytes());
        out
    }

    pub fn from_bytes(raw: &[u8]) -> Option<Self> {
        if raw.len() < SECCOMP_NOTIF_RESP_SIZE {
            return None;
        }
        Some(Self {
            id: u64::from_le_bytes(raw[0..8].try_into().ok()?),
            val: i64::from_le_bytes(raw[8..16].try_into().ok()?),
            error: i32::from_le_bytes(raw[16..20].try_into().ok()?),
            flags: u32::from_le_bytes(raw[20..24].try_into().ok()?),
        })
    }
}

/// Linux `struct seccomp_notif_addfd` (24 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeccompNotifAddfd {
    pub id: u64,
    pub flags: u32,
    pub srcfd: u32,
    pub newfd: u32,
    pub newfd_flags: u32,
}

impl SeccompNotifAddfd {
    pub const SIZE: usize = SECCOMP_NOTIF_ADDFD_SIZE;

    pub fn to_bytes(&self) -> [u8; SECCOMP_NOTIF_ADDFD_SIZE] {
        let mut out = [0u8; SECCOMP_NOTIF_ADDFD_SIZE];
        out[0..8].copy_from_slice(&self.id.to_le_bytes());
        out[8..12].copy_from_slice(&self.flags.to_le_bytes());
        out[12..16].copy_from_slice(&self.srcfd.to_le_bytes());
        out[16..20].copy_from_slice(&self.newfd.to_le_bytes());
        out[20..24].copy_from_slice(&self.newfd_flags.to_le_bytes());
        out
    }

    pub fn from_bytes(raw: &[u8]) -> Option<Self> {
        if raw.len() < SECCOMP_NOTIF_ADDFD_SIZE {
            return None;
        }
        Some(Self {
            id: u64::from_le_bytes(raw[0..8].try_into().ok()?),
            flags: u32::from_le_bytes(raw[8..12].try_into().ok()?),
            srcfd: u32::from_le_bytes(raw[12..16].try_into().ok()?),
            newfd: u32::from_le_bytes(raw[16..20].try_into().ok()?),
            newfd_flags: u32::from_le_bytes(raw[20..24].try_into().ok()?),
        })
    }
}

/// Wire bytes for `seccomp(SECCOMP_GET_NOTIF_SIZES, ...)`:
/// `{ u16 seccomp_notif, seccomp_notif_resp, seccomp_data }`.
pub fn seccomp_notif_sizes_bytes() -> [u8; SECCOMP_NOTIF_SIZES_SIZE] {
    let mut out = [0u8; SECCOMP_NOTIF_SIZES_SIZE];
    out[0..2].copy_from_slice(&(SECCOMP_NOTIF_SIZE as u16).to_le_bytes());
    out[2..4].copy_from_slice(&(SECCOMP_NOTIF_RESP_SIZE as u16).to_le_bytes());
    out[4..6].copy_from_slice(&(SECCOMP_DATA_SIZE as u16).to_le_bytes());
    out
}

/// Outcome of evaluating seccomp filters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeccompVerdict {
    Allow,
    Errno(u16),
    Trap,
    Trace,
    UserNotif,
    Kill,
}

/// Maps a raw `SECCOMP_RET_*` value to the action evaluated by Strat9.
pub fn seccomp_verdict_from_ret(ret: u32) -> SeccompVerdict {
    match ret & SECCOMP_RET_ACTION_FULL {
        SECCOMP_RET_ALLOW | SECCOMP_RET_LOG => SeccompVerdict::Allow,
        SECCOMP_RET_ERRNO => SeccompVerdict::Errno((ret & SECCOMP_RET_DATA) as u16),
        SECCOMP_RET_TRAP => SeccompVerdict::Trap,
        SECCOMP_RET_TRACE => SeccompVerdict::Trace,
        SECCOMP_RET_USER_NOTIF => SeccompVerdict::UserNotif,
        SECCOMP_RET_KILL_PROCESS | SECCOMP_RET_KILL_THREAD => SeccompVerdict::Kill,
        _ => SeccompVerdict::Kill,
    }
}

/// Legacy `SECCOMP_MODE_STRICT` allow-list (Linux x86_64).
pub fn seccomp_strict_allows_syscall(nr: u64) -> bool {
    matches!(nr, nr::READ | nr::WRITE | nr::RT_SIGRETURN | nr::EXIT)
}

fn decode_bpf_insn(raw: &[u8], pc: usize) -> Option<BpfInsn> {
    let off = pc.checked_mul(SECCOMP_FILTER_INSN_SIZE)?;
    let bytes = raw.get(off..off + SECCOMP_FILTER_INSN_SIZE)?;
    Some(BpfInsn {
        code: u16::from_le_bytes([bytes[0], bytes[1]]),
        jt: bytes[2],
        jf: bytes[3],
        k: u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
    })
}

fn abs_offset_in_bounds(k: u32, size: usize) -> bool {
    (k as usize)
        .checked_add(size)
        .map_or(false, |end| end <= SECCOMP_DATA_SIZE)
}

fn valid_seccomp_insn(insn: BpfInsn, pc: usize, count: usize) -> bool {
    let code = insn.code;
    let class = code & 0x07;
    match class {
        0x00 => match code {
            0x00 | 0x80 => true,
            0x20 => abs_offset_in_bounds(insn.k, 4),
            0x28 => abs_offset_in_bounds(insn.k, 2),
            0x30 => abs_offset_in_bounds(insn.k, 1),
            0x60 => (insn.k as usize) < SECCOMP_BPF_MEMWORDS,
            _ => false,
        },
        0x01 => match code {
            0x01 | 0x81 => true,
            0x61 => (insn.k as usize) < SECCOMP_BPF_MEMWORDS,
            _ => false,
        },
        0x02 => code == 0x02 && (insn.k as usize) < SECCOMP_BPF_MEMWORDS,
        0x03 => code == 0x03 && (insn.k as usize) < SECCOMP_BPF_MEMWORDS,
        0x04 => {
            let op = code & 0xF0;
            let src = code & 0x08;
            if !matches!(
                op,
                0x00 | 0x10 | 0x20 | 0x30 | 0x40 | 0x50 | 0x60 | 0x70 | 0x80 | 0x90 | 0xA0
            ) {
                return false;
            }
            if op == 0x80 && src != 0 {
                return false;
            }
            if (op == 0x60 || op == 0x70) && src == 0 && insn.k >= 32 {
                return false;
            }
            if (op == 0x30 || op == 0x90) && src == 0 && insn.k == 0 {
                return false;
            }
            true
        }
        0x05 => {
            let op = code & 0xF0;
            let src = code & 0x08;
            if op == 0x00 {
                if src != 0 {
                    return false;
                }
                let target = pc.saturating_add(1).saturating_add(insn.k as usize);
                target < count
            } else if matches!(op, 0x10 | 0x20 | 0x30 | 0x40) {
                (pc + 1 + insn.jt as usize) < count && (pc + 1 + insn.jf as usize) < count
            } else {
                false
            }
        }
        0x06 => code == 0x06 || code == 0x16,
        0x07 => code == 0x07 || code == 0x87,
        _ => false,
    }
}

/// Validates a raw classic BPF seccomp program (`len * sizeof(sock_filter)`).
pub fn validate_seccomp_filter(raw: &[u8]) -> bool {
    if raw.is_empty() || raw.len() % SECCOMP_FILTER_INSN_SIZE != 0 {
        return false;
    }
    let count = raw.len() / SECCOMP_FILTER_INSN_SIZE;
    if count > SECCOMP_FILTER_MAX_INSNS {
        return false;
    }
    let mut last_is_ret = false;
    for pc in 0..count {
        let Some(insn) = decode_bpf_insn(raw, pc) else {
            return false;
        };
        if !valid_seccomp_insn(insn, pc, count) {
            return false;
        }
        last_is_ret = (insn.code & 0x07) == 0x06;
    }
    last_is_ret
}

/// Evaluates a classic BPF seccomp program against `seccomp_data`.
///
/// Returns `None` when the program is invalid (the kernel rejects it on load
/// and treats corruption as a fatal fail-closed kill).
pub fn eval_seccomp_filter(raw: &[u8], data: &SeccompData) -> Option<SeccompVerdict> {
    if !validate_seccomp_filter(raw) {
        return None;
    }
    let count = raw.len() / SECCOMP_FILTER_INSN_SIZE;
    let packet = data.to_bytes();
    let mut a = 0u32;
    let mut x = 0u32;
    let mut mem = [0u32; SECCOMP_BPF_MEMWORDS];
    let mut pc = 0usize;
    while pc < count {
        let insn = decode_bpf_insn(raw, pc)?;
        let code = insn.code;
        match code & 0x07 {
            0x00 => {
                a = match code {
                    0x00 => insn.k,
                    0x20 | 0x28 | 0x30 => {
                        let n = match code {
                            0x20 => 4usize,
                            0x28 => 2usize,
                            _ => 1usize,
                        };
                        let off = insn.k as usize;
                        if off.checked_add(n)? > packet.len() {
                            return None;
                        }
                        let mut value = 0u32;
                        for i in 0..n {
                            value |= (packet[off + i] as u32) << (8 * i);
                        }
                        value
                    }
                    0x80 => SECCOMP_DATA_SIZE as u32,
                    0x60 => *mem.get(insn.k as usize)?,
                    _ => return None,
                };
                pc += 1;
            }
            0x01 => {
                x = match code {
                    0x01 => insn.k,
                    0x81 => SECCOMP_DATA_SIZE as u32,
                    0x61 => *mem.get(insn.k as usize)?,
                    _ => return None,
                };
                pc += 1;
            }
            0x02 => {
                *mem.get_mut(insn.k as usize)? = a;
                pc += 1;
            }
            0x03 => {
                *mem.get_mut(insn.k as usize)? = x;
                pc += 1;
            }
            0x04 => {
                let op = code & 0xF0;
                let operand = if code & 0x08 != 0 { x } else { insn.k };
                a = match op {
                    0x00 => a.wrapping_add(operand),
                    0x10 => a.wrapping_sub(operand),
                    0x20 => a.wrapping_mul(operand),
                    0x30 => {
                        if operand == 0 {
                            return None;
                        }
                        a / operand
                    }
                    0x40 => a | operand,
                    0x50 => a & operand,
                    0x60 => {
                        if operand >= 32 {
                            return None;
                        }
                        a << operand
                    }
                    0x70 => {
                        if operand >= 32 {
                            return None;
                        }
                        a >> operand
                    }
                    0x80 => 0u32.wrapping_sub(a),
                    0x90 => {
                        if operand == 0 {
                            return None;
                        }
                        a % operand
                    }
                    0xA0 => a ^ operand,
                    _ => return None,
                };
                pc += 1;
            }
            0x05 => {
                let op = code & 0xF0;
                if op == 0x00 {
                    pc = pc.checked_add(1)?.checked_add(insn.k as usize)?;
                } else {
                    let operand = if code & 0x08 != 0 { x } else { insn.k };
                    let taken = match op {
                        0x10 => a == operand,
                        0x20 => a > operand,
                        0x30 => a >= operand,
                        0x40 => (a & operand) != 0,
                        _ => return None,
                    };
                    pc = pc
                        .checked_add(1)?
                        .checked_add(if taken { insn.jt } else { insn.jf } as usize)?;
                }
                if pc >= count {
                    return None;
                }
            }
            0x06 => {
                let value = if code == 0x16 { a } else { insn.k };
                return Some(seccomp_verdict_from_ret(value));
            }
            0x07 => {
                match code {
                    0x07 => x = a,
                    0x87 => a = x,
                    _ => return None,
                }
                pc += 1;
            }
            _ => return None,
        }
    }
    None
}

// ── Signal constants ─────────────────────────────────────────────────────────

/// Linux signal numbers for the calls that need a raw number rather than a
/// Strat9 `Signal` enum.
pub mod signal {
    pub const SIGCHLD: u64 = 17;
    pub const SIGCONT: u64 = 18;
    pub const SIGSTOP: u64 = 19;
    pub const SIGTSTP: u64 = 20;
}

// ── MMAP flags ───────────────────────────────────────────────────────────────

pub const MAP_SHARED: u32 = 0x01;
pub const MAP_PRIVATE: u32 = 0x02;
pub const MAP_FIXED: u32 = 0x10;
pub const MAP_ANONYMOUS: u32 = 0x20;
pub const MAP_32BIT: u32 = 0x40;
pub const MAP_GROWSDOWN: u32 = 0x0100;
pub const MAP_DENYWRITE: u32 = 0x0800;
pub const MAP_LOCKED: u32 = 0x2000;
pub const MAP_NORESERVE: u32 = 0x4000;
pub const MAP_POPULATE: u32 = 0x8000;
pub const MAP_NONBLOCK: u32 = 0x10000;
pub const MAP_STACK: u32 = 0x20000;
pub const MAP_HUGETLB: u32 = 0x40000;
pub const MAP_FIXED_NOREPLACE: u32 = 0x100000;

/// Strat9 kernel mmap flag values used by the memory syscalls.
pub const STRAT9_MAP_HUGETLB: u32 = 1 << 11;

/// Translates Linux `mmap(2)` flags into Strat9 `SYS_MMAP` flags.
///
/// Linux passes hints the Strat9 allocator does not model (`MAP_STACK`,
/// `MAP_NORESERVE`, ...); they are dropped rather than rejected. The
/// structural flags (`SHARED`/`PRIVATE`/`FIXED`/`ANONYMOUS`) keep their bit
/// values and are forwarded. `MAP_HUGETLB` is remapped to the Strat9 bit.
/// Unknown bits are preserved so the kernel still rejects them with `EINVAL`.
pub fn linux_mmap_flags_to_strat9(flags: u32) -> u32 {
    const HINTS: u32 = MAP_32BIT
        | MAP_GROWSDOWN
        | MAP_DENYWRITE
        | MAP_LOCKED
        | MAP_NORESERVE
        | MAP_POPULATE
        | MAP_NONBLOCK
        | MAP_STACK;
    let mut out = flags & !HINTS;
    if out & MAP_HUGETLB != 0 {
        out = (out & !MAP_HUGETLB) | STRAT9_MAP_HUGETLB;
    }
    out
}

// ── Open flag translation (Strat9 -> Linux) ──────────────────────────────────

/// Translates Strat9 [`OpenFlags`] back into Linux `O_*` bits.
///
/// Used by `fcntl(F_GETFL)` so programs that inspect a descriptor see the
/// flags they passed to `open(2)`.
pub fn strat9_open_flags_to_linux(flags: OpenFlags) -> u32 {
    const O_RDONLY: u32 = 0;
    const O_WRONLY: u32 = 0o1;
    const O_RDWR: u32 = 0o2;
    const O_CREAT: u32 = 0o100;
    const O_EXCL: u32 = 0o200;
    const O_NOCTTY: u32 = 0o400;
    const O_TRUNC: u32 = 0o1000;
    const O_APPEND: u32 = 0o2000;
    const O_NONBLOCK: u32 = 0o4000;
    const O_DIRECTORY: u32 = 0o200000;
    const O_NOFOLLOW: u32 = 0o400000;
    const O_DIRECT: u32 = 0o40000;
    const O_SYNC: u32 = 0o4010000;

    let mut out = match (
        flags.contains(OpenFlags::READ),
        flags.contains(OpenFlags::WRITE),
    ) {
        (true, true) => O_RDWR,
        (false, true) => O_WRONLY,
        _ => O_RDONLY,
    };
    if flags.contains(OpenFlags::CREATE) {
        out |= O_CREAT;
    }
    if flags.contains(OpenFlags::EXCL) {
        out |= O_EXCL;
    }
    if flags.contains(OpenFlags::NOCTTY) {
        out |= O_NOCTTY;
    }
    if flags.contains(OpenFlags::TRUNCATE) {
        out |= O_TRUNC;
    }
    if flags.contains(OpenFlags::APPEND) {
        out |= O_APPEND;
    }
    if flags.contains(OpenFlags::NONBLOCK) {
        out |= O_NONBLOCK;
    }
    if flags.contains(OpenFlags::DIRECTORY) {
        out |= O_DIRECTORY;
    }
    if flags.contains(OpenFlags::NOFOLLOW) {
        out |= O_NOFOLLOW;
    }
    if flags.contains(OpenFlags::SYNC) {
        out |= O_SYNC;
    }
    if flags.contains(OpenFlags::DIRECT) {
        out |= O_DIRECT;
    }
    out
}

/// Linux `AT_*` constants used with the `*at` syscalls.
pub mod at {
    pub const FDCWD: i64 = -100;
    pub const SYMLINK_NOFOLLOW: u32 = 0x100;
    pub const REMOVEDIR: u32 = 0x200;
    pub const EMPTY_PATH: u32 = 0x1000;
}

/// Linux `preadv2`/`RWF_*` are not modelled; no extra constants needed yet.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::data::TimeSpec;

    #[test]
    fn stat_layout_matches_x86_64_linux() {
        assert_eq!(core::mem::size_of::<LinuxStat>(), 144);
        assert_eq!(core::mem::offset_of!(LinuxStat, st_dev), 0);
        assert_eq!(core::mem::offset_of!(LinuxStat, st_ino), 8);
        assert_eq!(core::mem::offset_of!(LinuxStat, st_nlink), 16);
        assert_eq!(core::mem::offset_of!(LinuxStat, st_mode), 24);
        assert_eq!(core::mem::offset_of!(LinuxStat, st_uid), 28);
        assert_eq!(core::mem::offset_of!(LinuxStat, st_gid), 32);
        assert_eq!(core::mem::offset_of!(LinuxStat, st_rdev), 40);
        assert_eq!(core::mem::offset_of!(LinuxStat, st_size), 48);
        assert_eq!(core::mem::offset_of!(LinuxStat, st_blksize), 56);
        assert_eq!(core::mem::offset_of!(LinuxStat, st_blocks), 64);
        assert_eq!(core::mem::offset_of!(LinuxStat, st_atime), 72);
        assert_eq!(core::mem::offset_of!(LinuxStat, st_atime_nsec), 80);
        assert_eq!(core::mem::offset_of!(LinuxStat, st_mtime), 88);
        assert_eq!(core::mem::offset_of!(LinuxStat, st_mtime_nsec), 96);
        assert_eq!(core::mem::offset_of!(LinuxStat, st_ctime), 104);
        assert_eq!(core::mem::offset_of!(LinuxStat, st_ctime_nsec), 112);
    }

    #[test]
    fn file_stat_converts_to_linux_stat() {
        let st = FileStat {
            st_dev: 7,
            st_ino: 42,
            st_mode: 0o100644,
            st_nlink: 0,
            st_uid: 1000,
            st_gid: 1001,
            st_rdev: 0,
            st_size: 4096,
            st_blksize: 512,
            st_blocks: 8,
            st_atime: TimeSpec {
                tv_sec: 1,
                tv_nsec: 2,
            },
            st_mtime: TimeSpec {
                tv_sec: 3,
                tv_nsec: 4,
            },
            st_ctime: TimeSpec {
                tv_sec: 5,
                tv_nsec: 6,
            },
        };
        let l = LinuxStat::from_file_stat(&st);
        assert_eq!(l.st_dev, 7);
        assert_eq!(l.st_ino, 42);
        assert_eq!(l.st_nlink, 1);
        assert_eq!(l.st_mode, 0o100644);
        assert_eq!(l.st_uid, 1000);
        assert_eq!(l.st_gid, 1001);
        assert_eq!(l.st_size, 4096);
        assert_eq!(l.st_blksize, 512);
        assert_eq!(l.st_blocks, 8);
        assert_eq!(l.st_atime, 1);
        assert_eq!(l.st_atime_nsec, 2);
        assert_eq!(l.st_mtime, 3);
        assert_eq!(l.st_mtime_nsec, 4);
        assert_eq!(l.st_ctime, 5);
        assert_eq!(l.st_ctime_nsec, 6);
    }

    #[test]
    fn utsname_is_390_bytes_and_nul_terminated() {
        let uts = LinuxUtsName::strat9_default(b"host");
        assert_eq!(uts.wire_bytes().len(), 390);
        assert_eq!(&uts.sysname[..6], b"Linux\0");
        assert_eq!(&uts.nodename[..5], b"host\0");
        assert_eq!(&uts.machine[..7], b"x86_64\0");
        assert_eq!(uts.domainname[64], 0);
    }

    #[test]
    fn dirent64_layout_is_rounded_to_eight() {
        assert_eq!(dirent64_reclen(1), 24);
        assert_eq!(dirent64_reclen(7), 32);
        assert_eq!(dirent64_reclen(8), 32);
        let mut buf = [0xAAu8; 32];
        let n = write_dirent64(&mut buf, 99, 123, 8, b"file").expect("encode");
        assert_eq!(n, 24);
        assert_eq!(u64::from_le_bytes(buf[0..8].try_into().unwrap()), 99);
        assert_eq!(i64::from_le_bytes(buf[8..16].try_into().unwrap()), 123);
        assert_eq!(u16::from_le_bytes(buf[16..18].try_into().unwrap()), 24);
        assert_eq!(buf[18], 8);
        assert_eq!(&buf[19..23], b"file");
        assert_eq!(buf[23], 0);
        assert_eq!(buf[24], 0xAA);
    }

    #[test]
    fn mmap_hints_are_dropped_and_hugetlb_is_remapped() {
        let s = linux_mmap_flags_to_strat9(MAP_PRIVATE | MAP_ANONYMOUS | MAP_STACK | MAP_NORESERVE);
        assert_eq!(s, MAP_PRIVATE | MAP_ANONYMOUS);
        let h = linux_mmap_flags_to_strat9(MAP_SHARED | MAP_HUGETLB);
        assert_eq!(h, MAP_SHARED | STRAT9_MAP_HUGETLB);
        let n = linux_mmap_flags_to_strat9(MAP_FIXED | MAP_FIXED_NOREPLACE);
        assert_eq!(n, MAP_FIXED | MAP_FIXED_NOREPLACE);
    }

    #[test]
    fn open_flags_roundtrip_through_linux() {
        use crate::flag::posix_oflags_to_strat9;
        for linux in [
            0u32,
            0o1,
            0o2,
            0o100,
            0o200,
            0o1000,
            0o2000,
            0o4000,
            0o200000,
            0o400000,
            0o4010000,
            0o2 | 0o100 | 0o1000 | 0o2000,
        ] {
            let strat9 = posix_oflags_to_strat9(linux);
            let back = strat9_open_flags_to_linux(strat9);
            assert_eq!(back, linux, "linux={:#o} back={:#o}", linux, back);
        }
    }

    fn bpf_insn(code: u16, jt: u8, jf: u8, k: u32) -> [u8; 8] {
        let mut out = [0u8; 8];
        out[0..2].copy_from_slice(&code.to_le_bytes());
        out[2] = jt;
        out[3] = jf;
        out[4..8].copy_from_slice(&k.to_le_bytes());
        out
    }

    fn bpf_program(buf: &mut [u8], insns: &[[u8; 8]]) -> usize {
        let len = insns.len() * SECCOMP_FILTER_INSN_SIZE;
        assert!(len <= buf.len());
        for (i, insn) in insns.iter().enumerate() {
            buf[i * 8..i * 8 + 8].copy_from_slice(insn);
        }
        len
    }

    #[test]
    fn seccomp_data_wire_layout() {
        let data = SeccompData {
            nr: 39,
            arch: AUDIT_ARCH_X86_64,
            instruction_pointer: 0x1122_3344_5566_7788,
            args: [1, 2, 3, 4, 5, 6],
        };
        let raw = data.to_bytes();
        assert_eq!(SECCOMP_DATA_SIZE, 64);
        assert_eq!(SOCK_FPROG_SIZE, 16);
        assert_eq!(&raw[0..4], &39i32.to_le_bytes());
        assert_eq!(&raw[4..8], &AUDIT_ARCH_X86_64.to_le_bytes());
        assert_eq!(&raw[8..16], &0x1122_3344_5566_7788u64.to_le_bytes());
        assert_eq!(&raw[16..24], &1u64.to_le_bytes());
        assert_eq!(&raw[56..64], &6u64.to_le_bytes());
    }

    #[test]
    fn seccomp_bpf_allow_errno_kill() {
        let mut buf = [0u8; 64];
        let insns = [
            bpf_insn(0x20, 0, 0, 0),
            bpf_insn(0x15, 0, 1, 39),
            bpf_insn(0x06, 0, 0, SECCOMP_RET_ERRNO | 13),
            bpf_insn(0x06, 0, 0, SECCOMP_RET_ALLOW),
        ];
        let len = bpf_program(&mut buf, &insns);
        assert!(validate_seccomp_filter(&buf[..len]));
        let mut data = SeccompData {
            nr: 39,
            arch: AUDIT_ARCH_X86_64,
            instruction_pointer: 0,
            args: [0; 6],
        };
        assert_eq!(
            eval_seccomp_filter(&buf[..len], &data),
            Some(SeccompVerdict::Errno(13))
        );
        data.nr = 102;
        assert_eq!(
            eval_seccomp_filter(&buf[..len], &data),
            Some(SeccompVerdict::Allow)
        );

        let kill_insns = [
            bpf_insn(0x20, 0, 0, 0),
            bpf_insn(0x15, 0, 1, 39),
            bpf_insn(0x06, 0, 0, SECCOMP_RET_KILL_PROCESS),
            bpf_insn(0x06, 0, 0, SECCOMP_RET_ALLOW),
        ];
        let len = bpf_program(&mut buf, &kill_insns);
        data.nr = 39;
        assert_eq!(
            eval_seccomp_filter(&buf[..len], &data),
            Some(SeccompVerdict::Kill)
        );
        assert_eq!(
            eval_seccomp_filter(&buf[..len], &data),
            Some(SeccompVerdict::Kill)
        );

        for (ret, expected) in [
            (SECCOMP_RET_TRAP, SeccompVerdict::Trap),
            (SECCOMP_RET_TRACE, SeccompVerdict::Trace),
            (SECCOMP_RET_USER_NOTIF, SeccompVerdict::UserNotif),
            (SECCOMP_RET_LOG, SeccompVerdict::Allow),
        ] {
            let insns = [
                bpf_insn(0x20, 0, 0, 0),
                bpf_insn(0x15, 0, 1, 39),
                bpf_insn(0x06, 0, 0, ret),
                bpf_insn(0x06, 0, 0, SECCOMP_RET_ALLOW),
            ];
            let len = bpf_program(&mut buf, &insns);
            data.nr = 39;
            assert_eq!(eval_seccomp_filter(&buf[..len], &data), Some(expected));
        }
    }

    #[test]
    fn seccomp_notif_wire_layout_and_ioctls() {
        assert_eq!(SECCOMP_FILTER_FLAG_NEW_LISTENER, 8);
        assert_eq!(SECCOMP_IOCTL_NOTIF_RECV, 0xC050_2100);
        assert_eq!(SECCOMP_IOCTL_NOTIF_SEND, 0xC018_2101);
        assert_eq!(SECCOMP_IOCTL_NOTIF_ID_VALID, 0x4008_2102);
        assert_eq!(SECCOMP_IOCTL_NOTIF_ADDFD, 0x4018_2103);
        assert_eq!(SECCOMP_USER_NOTIF_FLAG_CONTINUE, 1);
        assert_eq!(SECCOMP_ADDFD_FLAG_SETFD, 1);
        assert_eq!(SECCOMP_ADDFD_FLAG_SEND, 2);
        assert_eq!(seccomp_notif_sizes_bytes(), [80, 0, 24, 0, 64, 0]);

        let data = SeccompData {
            nr: 39,
            arch: AUDIT_ARCH_X86_64,
            instruction_pointer: 0x1234_5678_9abc,
            args: [1, 2, 3, 4, 5, 6],
        };
        let notif = SeccompNotif {
            id: 0x1122_3344_5566_7788,
            pid: 42,
            flags: 0,
            data,
        };
        let raw = notif.to_bytes();
        assert_eq!(raw.len(), SECCOMP_NOTIF_SIZE);
        assert_eq!(SeccompNotif::from_bytes(&raw), Some(notif));

        let resp = SeccompNotifResp {
            id: notif.id,
            val: -13,
            error: -1,
            flags: 1,
        };
        let raw = resp.to_bytes();
        assert_eq!(raw.len(), 24);
        assert_eq!(SeccompNotifResp::from_bytes(&raw), Some(resp));

        let addfd = SeccompNotifAddfd {
            id: notif.id,
            flags: SECCOMP_ADDFD_FLAG_SETFD | SECCOMP_ADDFD_FLAG_SEND,
            srcfd: 5,
            newfd: 100,
            newfd_flags: 0o2000000,
        };
        let raw = addfd.to_bytes();
        assert_eq!(raw.len(), SECCOMP_NOTIF_ADDFD_SIZE);
        assert_eq!(raw.len(), 24);
        assert_eq!(SeccompNotifAddfd::from_bytes(&raw), Some(addfd));
    }

    #[test]
    fn seccomp_strict_allow_list() {
        assert!(seccomp_strict_allows_syscall(nr::READ));
        assert!(seccomp_strict_allows_syscall(nr::WRITE));
        assert!(seccomp_strict_allows_syscall(nr::RT_SIGRETURN));
        assert!(seccomp_strict_allows_syscall(nr::EXIT));
        assert!(!seccomp_strict_allows_syscall(nr::GETPID));
        assert!(!seccomp_strict_allows_syscall(nr::SOCKET));
        assert!(!seccomp_strict_allows_syscall(nr::EXIT_GROUP));
        assert!(!seccomp_strict_allows_syscall(nr::OPENAT));
    }

    #[test]
    fn seccomp_bpf_arch_args_and_alu() {
        let mut buf = [0u8; 64];
        let insns = [
            bpf_insn(0x20, 0, 0, 4),
            bpf_insn(0x15, 0, 3, AUDIT_ARCH_X86_64),
            bpf_insn(0x20, 0, 0, 16),
            bpf_insn(0x15, 0, 1, 7),
            bpf_insn(0x06, 0, 0, SECCOMP_RET_ALLOW),
            bpf_insn(0x06, 0, 0, SECCOMP_RET_ERRNO | 1),
        ];
        let len = bpf_program(&mut buf, &insns);
        assert!(validate_seccomp_filter(&buf[..len]));
        let mut data = SeccompData {
            nr: 1,
            arch: AUDIT_ARCH_X86_64,
            instruction_pointer: 0,
            args: [7, 0, 0, 0, 0, 0],
        };
        assert_eq!(
            eval_seccomp_filter(&buf[..len], &data),
            Some(SeccompVerdict::Allow)
        );
        data.args[0] = 8;
        assert_eq!(
            eval_seccomp_filter(&buf[..len], &data),
            Some(SeccompVerdict::Errno(1))
        );
        data.arch = 0;
        data.args[0] = 7;
        assert_eq!(
            eval_seccomp_filter(&buf[..len], &data),
            Some(SeccompVerdict::Errno(1))
        );

        let ret_a = [
            bpf_insn(0x00, 0, 0, SECCOMP_RET_ALLOW),
            bpf_insn(0x16, 0, 0, 0),
        ];
        let len = bpf_program(&mut buf, &ret_a);
        assert_eq!(
            eval_seccomp_filter(&buf[..len], &data),
            Some(SeccompVerdict::Allow)
        );

        // Load nr, store to scratch, reload via LDX, compare X, return errno.
        let misc = [
            bpf_insn(0x20, 0, 0, 0),
            bpf_insn(0x02, 0, 0, 0),
            bpf_insn(0x01, 0, 0, 39),
            bpf_insn(0x60, 0, 0, 0),
            bpf_insn(0x2D, 0, 1, 0), // JGT X: A > X?
            bpf_insn(0x06, 0, 0, SECCOMP_RET_ALLOW),
            bpf_insn(0x06, 0, 0, SECCOMP_RET_ERRNO | 2),
        ];
        let len = bpf_program(&mut buf, &misc);
        let mut d = SeccompData {
            nr: 39,
            arch: AUDIT_ARCH_X86_64,
            instruction_pointer: 0,
            args: [0; 6],
        };
        assert_eq!(
            eval_seccomp_filter(&buf[..len], &d),
            Some(SeccompVerdict::Errno(2))
        );
        d.nr = 40;
        assert_eq!(
            eval_seccomp_filter(&buf[..len], &d),
            Some(SeccompVerdict::Allow)
        );
    }

    #[test]
    fn seccomp_bpf_rejects_invalid_programs() {
        assert!(!validate_seccomp_filter(&[]));
        assert!(!validate_seccomp_filter(&[0u8; 7]));
        let mut buf = [0u8; 64];
        let bad_jump = [
            bpf_insn(0x15, 0, 5, 0),
            bpf_insn(0x06, 0, 0, SECCOMP_RET_ALLOW),
        ];
        let len = bpf_program(&mut buf, &bad_jump);
        assert!(!validate_seccomp_filter(&buf[..len]));
        let no_ret = [bpf_insn(0x20, 0, 0, 0)];
        let len = bpf_program(&mut buf, &no_ret);
        assert!(!validate_seccomp_filter(&buf[..len]));
        let bad_abs = [
            bpf_insn(0x20, 0, 0, 61),
            bpf_insn(0x06, 0, 0, SECCOMP_RET_ALLOW),
        ];
        let len = bpf_program(&mut buf, &bad_abs);
        assert!(!validate_seccomp_filter(&buf[..len]));
        let bad_div = [
            bpf_insn(0x34, 0, 0, 0),
            bpf_insn(0x06, 0, 0, SECCOMP_RET_ALLOW),
        ];
        let len = bpf_program(&mut buf, &bad_div);
        assert!(!validate_seccomp_filter(&buf[..len]));
    }

    #[test]
    fn sockaddr_un_roundtrip_and_validation() {
        let mut raw = [0u8; SOCKADDR_UN_MAX_LEN];
        let len = encode_sockaddr_un("/unix-test", &mut raw).unwrap();
        assert_eq!(len, 13);
        assert_eq!(parse_sockaddr_un(&raw[..len]), Some((false, "/unix-test")));
        assert!(parse_sockaddr_un(&raw[..2]).is_none());

        let len = encode_sockaddr_un("\0abstract", &mut raw).unwrap();
        assert_eq!(len, 11);
        assert_eq!(parse_sockaddr_un(&raw[..len]), Some((true, "abstract")));

        let mut bad = [0u8; 6];
        bad[0..2].copy_from_slice(&7u16.to_le_bytes());
        bad[2] = b'x';
        assert!(parse_sockaddr_un(&bad).is_none());
        assert!(encode_sockaddr_un("", &mut raw).is_none());
        assert!(encode_sockaddr_un("/x", &mut [0u8; 2]).is_none());
    }

    #[test]
    fn scm_rights_roundtrip_and_validation() {
        let mut buf = [0u8; 32];
        let len = encode_scm_rights(&[3, 5], &mut buf).unwrap();
        assert_eq!(len, 24);
        let mut out = [0i32; 4];
        assert_eq!(parse_scm_rights(&buf[..len], &mut out), Some(2));
        assert_eq!(&out[..2], &[3, 5]);
        out.fill(0);
        assert_eq!(parse_scm_rights(&buf, &mut out), Some(2));

        let mut too_small = [0i32; 1];
        assert!(parse_scm_rights(&buf[..len], &mut too_small).is_none());
        assert!(parse_scm_rights(&buf[..15], &mut out).is_some()); // trailing header skipped
        assert!(parse_scm_rights(&buf[..12], &mut out).is_some());
        buf[0..8].copy_from_slice(&1000u64.to_le_bytes());
        assert!(parse_scm_rights(&buf[..len], &mut out).is_none());
        buf[0..8].copy_from_slice(&21u64.to_le_bytes());
        assert!(parse_scm_rights(&buf[..24], &mut out).is_none()); // non-multiple fd bytes
        let mut short = [0u8; 8];
        assert!(encode_scm_rights(&[1, 2], &mut short).is_none());
    }

    #[test]
    fn scm_credentials_and_control_roundtrip() {
        let cred = ScmCredentials {
            pid: 1234,
            uid: 1000,
            gid: 1001,
        };
        let mut buf = [0u8; 64];
        let len = encode_scm_credentials(&cred, &mut buf).unwrap();
        assert_eq!(len, 32);
        assert_eq!(SO_PASSCRED, 16);
        let mut fds = [0i32; 4];
        let (count, parsed) = parse_scm_control(&buf[..len], &mut fds).unwrap();
        assert_eq!(count, 0);
        assert_eq!(parsed, Some(cred));

        let mut combined = [0u8; 64];
        let rlen = encode_scm_rights(&[7], &mut combined).unwrap();
        let clen = encode_scm_credentials(&cred, &mut combined[rlen..]).unwrap();
        assert_eq!(clen, 32);
        let (count, parsed) = parse_scm_control(&combined[..rlen + clen], &mut fds).unwrap();
        assert_eq!(count, 1);
        assert_eq!(fds[0], 7);
        assert_eq!(parsed, Some(cred));

        let mut malformed = [0u8; 32];
        let len = encode_scm_credentials(&cred, &mut malformed).unwrap();
        let (_, parsed) = parse_scm_control(&malformed[..len], &mut fds).unwrap();
        assert_eq!(parsed, Some(cred));
        malformed[0..8].copy_from_slice(&20u64.to_le_bytes());
        assert!(parse_scm_control(&malformed[..24], &mut fds).is_none());
    }

    #[test]
    fn scm_security_roundtrip_and_options() {
        let cred = ScmCredentials {
            pid: 77,
            uid: 1000,
            gid: 1001,
        };
        assert_eq!(SO_PEERCRED, 17);
        assert_eq!(SO_PASSSEC, 34);
        assert_eq!(SO_PEERSEC, 31);
        let mut buf = [0u8; 128];
        let rlen = encode_scm_rights(&[4], &mut buf).unwrap();
        let clen = encode_scm_credentials(&cred, &mut buf[rlen..]).unwrap();
        let slen = encode_scm_security("strat9:host", &mut buf[rlen + clen..]).unwrap();
        let mut fds = [0i32; 4];
        let (count, parsed_cred, parsed_sec) =
            parse_scm_control_with_security(&buf[..rlen + clen + slen], &mut fds).unwrap();
        assert_eq!(count, 1);
        assert_eq!(fds[0], 4);
        assert_eq!(parsed_cred, Some(cred));
        assert_eq!(parsed_sec, Some(&b"strat9:host"[..]));

        let mut peersec = [0u8; 32];
        assert_eq!(
            encode_peersec_context("strat9:host", &mut peersec),
            Some(12)
        );
        assert_eq!(&peersec[..12], b"strat9:host\0");
        assert!(encode_peersec_context("strat9:host", &mut [0u8; 4]).is_none());

        let mut sec_only = [0u8; 64];
        let len = encode_scm_security("abc", &mut sec_only).unwrap();
        assert_eq!(len, 24);
        let (count, cred, sec) =
            parse_scm_control_with_security(&sec_only[..len], &mut fds).unwrap();
        assert_eq!(count, 0);
        assert_eq!(cred, None);
        assert_eq!(sec, Some(&b"abc"[..]));
        assert!(encode_scm_security("long-label", &mut [0u8; 8]).is_none());
        sec_only[0..8].copy_from_slice(&100u64.to_le_bytes());
        assert!(parse_scm_control_with_security(&sec_only[..len], &mut fds).is_none());
    }

    #[test]
    fn timespec_timeout_parsing() {
        let mut raw = [0u8; 16];
        raw[0..8].copy_from_slice(&1i64.to_le_bytes());
        raw[8..16].copy_from_slice(&500i64.to_le_bytes());
        assert_eq!(parse_timespec_ns(&raw), Some(1_000_000_500));
        let zero = [0u8; 16];
        assert_eq!(parse_timespec_ns(&zero), Some(0));
        let mut bad = raw;
        bad[0..8].copy_from_slice(&(-1i64).to_le_bytes());
        assert!(parse_timespec_ns(&bad).is_none());
        bad[0..8].copy_from_slice(&0i64.to_le_bytes());
        bad[8..16].copy_from_slice(&1_000_000_000i64.to_le_bytes());
        assert!(parse_timespec_ns(&bad).is_none());
        assert!(parse_timespec_ns(&raw[..8]).is_none());
    }

    #[test]
    fn sockaddr_in_roundtrip_and_validation() {
        let sa = SockAddrIn {
            family: 2,
            port: 8080,
            addr: [10, 0, 0, 7],
        };
        let raw = sa.to_bytes();
        assert_eq!(&raw[0..2], &[2, 0]);
        assert_eq!(&raw[2..4], &[0x1f, 0x90]);
        assert_eq!(SockAddrIn::parse(&raw), Some(sa));
        assert!(SockAddrIn::parse(&raw[..8]).is_none());
        let mut bad = raw;
        bad[0] = 10;
        assert!(SockAddrIn::parse(&bad).is_none());
    }

    #[test]
    fn net_paths_match_strate_net_routes() {
        let a = [192, 168, 1, 20];
        assert_eq!(
            LinuxNetPath::tcp_connect(a, 443, 0).unwrap().as_str(),
            "/net/tcp/connect/192.168.1.20/443"
        );
        assert_eq!(
            LinuxNetPath::tcp_connect(a, 443, 40000).unwrap().as_str(),
            "/net/tcp/connect/192.168.1.20/443/40000"
        );
        assert_eq!(
            LinuxNetPath::tcp_accept(8080).unwrap().as_str(),
            "/net/tcp/accept/8080"
        );
        assert_eq!(
            LinuxNetPath::tcp_adopt(42).unwrap().as_str(),
            "/net/tcp/adopt/42"
        );
        assert_eq!(
            LinuxNetPath::udp_bind(9999).unwrap().as_str(),
            "/net/udp/bind/9999"
        );
        assert_eq!(
            LinuxNetPath::udp_connect(a, 53).unwrap().as_str(),
            "/net/udp/connect/192.168.1.20/53"
        );
        assert_eq!(
            LinuxNetPath::udp_send(a, 53).unwrap().as_str(),
            "/net/udp/send/192.168.1.20/53"
        );
        assert_eq!(
            LinuxNetPath::udp_send([255, 255, 255, 255], 65535)
                .unwrap()
                .as_str(),
            "/net/udp/send/255.255.255.255/65535"
        );
    }

    #[test]
    fn syscall_name_table_maps_common_calls() {
        assert_eq!(syscall_number_by_name("read"), Some(0));
        assert_eq!(syscall_number_by_name("write"), Some(1));
        assert_eq!(syscall_number_by_name("waitid"), Some(247));
        assert_eq!(syscall_number_by_name("getcpu"), Some(309));
        assert_eq!(syscall_number_by_name("seccomp"), Some(317));
        assert_eq!(syscall_number_by_name("prctl"), Some(157));
        assert_eq!(nr::SECCOMP, 317);
        assert_eq!(nr::PRCTL, 157);
        assert_eq!(syscall_number_by_name("io_uring_setup"), Some(425));
        assert_eq!(syscall_number_by_name("not_a_syscall"), None);
    }

    #[test]
    fn parses_net_tcp_connections_lines() {
        let established = parse_tcp_connection_line(
            "fid=7 local=10.0.0.2:40000 remote=10.0.0.1:80 state=ESTABLISHED",
        )
        .unwrap();
        assert_eq!(established.fid, 7);
        assert_eq!(established.local_addr, [10, 0, 0, 2]);
        assert_eq!(established.local_port, 40000);
        assert_eq!(established.remote_addr, [10, 0, 0, 1]);
        assert_eq!(established.remote_port, 80);
        assert_eq!(established.state, TcpConnState::Established);

        let pending = parse_tcp_connection_line(
            "fid=9 local_port=40001 remote=192.168.0.1:443 state=SYN-SENT",
        )
        .unwrap();
        assert_eq!(pending.local_port, 40001);
        assert_eq!(pending.state, TcpConnState::SynSent);
        assert_eq!(pending.remote_addr, [192, 168, 0, 1]);

        assert!(parse_tcp_connection_line("none").is_none());
        assert!(parse_tcp_connection_line("state=CLOSED").is_none());
        assert_eq!(
            parse_ipv4_port("1.2.3.4:65535"),
            Some(([1, 2, 3, 4], 65535))
        );
        assert_eq!(parse_ipv4_port("1.2.3.4:65536"), None);
        assert_eq!(parse_ipv4_port("1.2.3:80"), None);
        assert_eq!(parse_ipv4_port("1.2.3.4.5:80"), None);
    }
    #[test]
    fn statx_layout_and_conversion_match_linux() {
        assert_eq!(LinuxStatx::SIZE, 256);
        let mut st = FileStat::zeroed();
        st.st_dev = (8 << 8) | 1;
        st.st_ino = 77;
        st.st_mode = 0o100644;
        st.st_nlink = 2;
        st.st_uid = 1000;
        st.st_gid = 1001;
        st.st_size = 4096;
        st.st_blksize = 4096;
        st.st_blocks = 8;
        st.st_atime = crate::data::TimeSpec::from_nanos(1_500_000_000);
        st.st_mtime = crate::data::TimeSpec::from_nanos(2_000_000_001);
        st.st_ctime = crate::data::TimeSpec::from_nanos(3_000_000_002);
        let sx = LinuxStatx::from_file_stat(&st);
        assert_eq!(sx.stx_mask, STATX_BASIC_STATS);
        assert_eq!(sx.stx_ino, 77);
        assert_eq!(sx.stx_mode, 0o100644);
        assert_eq!(sx.stx_nlink, 2);
        assert_eq!(sx.stx_uid, 1000);
        assert_eq!(sx.stx_gid, 1001);
        assert_eq!(sx.stx_size, 4096);
        assert_eq!(sx.stx_blksize, 4096);
        assert_eq!(sx.stx_blocks, 8);
        assert_eq!(sx.stx_atime.tv_sec, 1);
        assert_eq!(sx.stx_atime.tv_nsec, 500_000_000);
        assert_eq!(sx.stx_mtime.tv_sec, 2);
        assert_eq!(sx.stx_mtime.tv_nsec, 1);
        assert_eq!(sx.stx_ctime.tv_sec, 3);
        assert_eq!(sx.stx_ctime.tv_nsec, 2);
        assert_eq!(sx.stx_dev_major, 8);
        assert_eq!(sx.stx_dev_minor, 1);
        assert_eq!(sx.wire_bytes().len(), 256);
    }

    #[test]
    fn open_how_and_clone_args_sizes() {
        assert_eq!(LINUX_OPEN_HOW_SIZE, 24);
        assert_eq!(LINUX_CLONE_ARGS_SIZE, 88);
        assert_eq!(LINUX_CLONE_ARGS_SIZE_VER0, 64);
        let how = LinuxOpenHow {
            flags: 0o2000000,
            mode: 0o755,
            resolve: RESOLVE_BENEATH,
        };
        assert_eq!(how.as_bytes().len(), 24);
        let args = LinuxCloneArgs {
            flags: CLONE_VM | CLONE_THREAD,
            stack: 0x1000,
            stack_size: 0x2000,
            ..LinuxCloneArgs::default()
        };
        assert_eq!(args.as_bytes().len(), 88);
        assert_eq!(CLONE_VM, 0x100);
        assert_eq!(CLONE_THREAD, 0x1_0000);
    }
}
