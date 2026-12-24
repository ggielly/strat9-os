// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2023-26 Guillaume Gielly

use strat9_abi::{
    data::{SiloIdMap, SiloLaunch, SiloMountDesc, SiloSeccompRule},
    syscall::{PROC_ABI_LINUX, PROC_ABI_NATIVE, SYS_PROC_SET_ABI, SYS_SILO_SET_LAUNCH},
};

#[test]
fn silo_launch_wire_layout_is_stable() {
    assert_eq!(core::mem::size_of::<SiloLaunch>(), 232);
    assert_eq!(core::mem::offset_of!(SiloLaunch, argv_ptr), 0);
    assert_eq!(core::mem::offset_of!(SiloLaunch, argv_len), 8);
    assert_eq!(core::mem::offset_of!(SiloLaunch, env_ptr), 16);
    assert_eq!(core::mem::offset_of!(SiloLaunch, env_len), 24);
    assert_eq!(core::mem::offset_of!(SiloLaunch, cwd_ptr), 32);
    assert_eq!(core::mem::offset_of!(SiloLaunch, cwd_len), 40);
    assert_eq!(core::mem::offset_of!(SiloLaunch, root_ptr), 48);
    assert_eq!(core::mem::offset_of!(SiloLaunch, root_len), 56);
    assert_eq!(core::mem::offset_of!(SiloLaunch, hostname_ptr), 64);
    assert_eq!(core::mem::offset_of!(SiloLaunch, hostname_len), 72);
    assert_eq!(core::mem::offset_of!(SiloLaunch, domainname_ptr), 80);
    assert_eq!(core::mem::offset_of!(SiloLaunch, domainname_len), 88);
    assert_eq!(core::mem::offset_of!(SiloLaunch, uid), 96);
    assert_eq!(core::mem::offset_of!(SiloLaunch, gid), 104);
    assert_eq!(core::mem::offset_of!(SiloLaunch, mounts_ptr), 112);
    assert_eq!(core::mem::offset_of!(SiloLaunch, mounts_count), 120);
    assert_eq!(core::mem::offset_of!(SiloLaunch, root_flags), 128);
    assert_eq!(core::mem::offset_of!(SiloLaunch, namespace_flags), 136);
    assert_eq!(core::mem::offset_of!(SiloLaunch, seccomp_default), 144);
    assert_eq!(core::mem::offset_of!(SiloLaunch, seccomp_rules_ptr), 152);
    assert_eq!(core::mem::offset_of!(SiloLaunch, seccomp_rules_count), 160);
    assert_eq!(
        core::mem::offset_of!(SiloLaunch, time_monotonic_offset_ns),
        168
    );
    assert_eq!(
        core::mem::offset_of!(SiloLaunch, time_boottime_offset_ns),
        176
    );
    assert_eq!(core::mem::offset_of!(SiloLaunch, uid_map_ptr), 184);
    assert_eq!(core::mem::offset_of!(SiloLaunch, uid_map_count), 192);
    assert_eq!(core::mem::offset_of!(SiloLaunch, gid_map_ptr), 200);
    assert_eq!(core::mem::offset_of!(SiloLaunch, gid_map_count), 208);
    assert_eq!(core::mem::offset_of!(SiloLaunch, cgroups_path_ptr), 216);
    assert_eq!(core::mem::offset_of!(SiloLaunch, cgroups_path_len), 224);
    assert_eq!(core::mem::size_of::<SiloIdMap>(), 16);
    assert_eq!(core::mem::offset_of!(SiloIdMap, container_id), 0);
    assert_eq!(core::mem::offset_of!(SiloIdMap, host_id), 4);
    assert_eq!(core::mem::offset_of!(SiloIdMap, size), 8);
    assert_eq!(core::mem::offset_of!(SiloIdMap, _reserved), 12);
    assert_eq!(core::mem::size_of::<SiloSeccompRule>(), 8);
    assert_eq!(SiloSeccompRule::ACTION_ALLOW, 0);
    assert_eq!(SiloSeccompRule::ACTION_ERRNO, 1);
    assert_eq!(SiloSeccompRule::ACTION_KILL, 2);
}

#[test]
fn silo_mount_desc_layout_is_stable() {
    assert_eq!(core::mem::size_of::<SiloMountDesc>(), 40);
    assert_eq!(core::mem::offset_of!(SiloMountDesc, dest_ptr), 0);
    assert_eq!(core::mem::offset_of!(SiloMountDesc, dest_len), 8);
    assert_eq!(core::mem::offset_of!(SiloMountDesc, src_ptr), 16);
    assert_eq!(core::mem::offset_of!(SiloMountDesc, src_len), 24);
    assert_eq!(core::mem::offset_of!(SiloMountDesc, flags), 32);
}

#[test]
fn linux_abi_syscall_numbers_are_stable() {
    assert_eq!(SiloLaunch::NS_FLAG_PID, 1);
    assert_eq!(SiloLaunch::NS_FLAG_UTS, 1 << 1);
    assert_eq!(SiloLaunch::NS_FLAG_MOUNT, 1 << 2);
    assert_eq!(SiloLaunch::NS_FLAG_IPC, 1 << 3);
    assert_eq!(SiloLaunch::NS_FLAG_NET, 1 << 4);
    assert_eq!(SiloLaunch::NS_FLAG_USER, 1 << 5);
    assert_eq!(SiloLaunch::NS_FLAG_CGROUP, 1 << 6);
    assert_eq!(SiloLaunch::NS_FLAG_TIME, 1 << 7);
    assert_eq!(SiloLaunch::NS_FLAG_ALL, 0xff);
    assert_eq!(
        SiloLaunch::namespace_flag_for_oci("pid"),
        Some(SiloLaunch::NS_FLAG_PID)
    );
    assert_eq!(
        SiloLaunch::namespace_flag_for_oci("network"),
        Some(SiloLaunch::NS_FLAG_NET)
    );
    assert_eq!(
        SiloLaunch::namespace_flag_for_oci("cgroup"),
        Some(SiloLaunch::NS_FLAG_CGROUP)
    );
    assert_eq!(SiloLaunch::namespace_flag_for_oci("bogus"), None);
    assert_eq!(SYS_PROC_SET_ABI, 313);
    assert_eq!(SYS_SILO_SET_LAUNCH, 815);
    assert_eq!(PROC_ABI_NATIVE, 0);
    assert_eq!(PROC_ABI_LINUX, 1);
}
