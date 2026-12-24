// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2023-26 Guillaume Gielly

use crate::{
    json::{self, Value},
    plan::{compile, parse_and_compile, LINUX_ABI_SILO_FLAG},
    spec::parse_config,
    OciError,
};

const MINIMAL: &[u8] = br#"{
  "ociVersion": "1.0.2",
  "root": {"path": "rootfs"},
  "process": {"args": ["/demo"], "cwd": "/", "user": {"uid": 0, "gid": 0}}
}"#;

const FULL: &[u8] = br#"{
  "ociVersion": "1.1.0",
  "hostname": "box",
  "domainname": "lan",
  "annotations": {
    "org.opencontainers.image.title": "demo",
    "org.example/escaped": "a\tb\"c"
  },
  "root": {"path": "./rootfs", "readonly": true},
  "process": {
    "terminal": true,
    "noNewPrivileges": true,
    "cwd": "/work",
    "env": ["PATH=/bin", "HOME=/work"],
    "args": ["/bin/sh", "-c", "echo hi"],
    "user": {"uid": 1000, "gid": 1001, "additionalGids": [10, 20]}
  },
  "mounts": [
    {"destination": "/proc", "type": "proc", "source": "proc", "options": ["nosuid", "ro"]},
    {"destination": "/tmp", "type": "tmpfs", "options": ["nosuid"]}
  ],
  "linux": {"namespaces": [{"type": "pid"}, {"type": "mount"}]}
}"#;

#[test]
fn json_is_already_tested_here_too() {
    let value = json::parse(br#"{"x": [true, "s", 3]}"#).unwrap();
    assert_eq!(value.get("x").unwrap().as_array().unwrap().len(), 3);
    assert!(matches!(value, Value::Object(_)));
}

#[test]
fn parses_minimal_oci_spec() {
    let spec = parse_config(MINIMAL).unwrap();
    assert_eq!(spec.oci_version, "1.0.2");
    let root = spec.root.unwrap();
    assert_eq!(root.path, "rootfs");
    assert!(!root.readonly);
    let process = spec.process.unwrap();
    assert_eq!(process.args, vec!["/demo".to_string()]);
    assert_eq!(process.cwd.as_deref(), Some("/"));
    assert_eq!((process.uid, process.gid), (0, 0));
}

#[test]
fn parses_full_oci_spec() {
    let spec = parse_config(FULL).unwrap();
    assert_eq!(spec.oci_version, "1.1.0");
    assert_eq!(spec.hostname.as_deref(), Some("box"));
    assert_eq!(spec.domainname.as_deref(), Some("lan"));
    assert_eq!(spec.annotations.len(), 2);
    assert_eq!(
        spec.annotations
            .get("org.example/escaped")
            .map(String::as_str),
        Some("a\tb\"c")
    );
    let process = spec.process.unwrap();
    assert_eq!(process.args.len(), 3);
    assert_eq!(
        process.env,
        vec!["PATH=/bin".to_string(), "HOME=/work".to_string()]
    );
    assert_eq!(process.cwd.as_deref(), Some("/work"));
    assert_eq!((process.uid, process.gid), (1000, 1001));
    assert_eq!(process.additional_gids, vec![10, 20]);
    assert!(process.terminal);
    assert!(process.no_new_privileges);
    assert_eq!(spec.mounts.len(), 2);
    assert_eq!(spec.mounts[0].destination, "/proc");
    assert_eq!(
        spec.mounts[0].options,
        vec!["nosuid".to_string(), "ro".to_string()]
    );
    assert_eq!(
        spec.namespaces,
        vec!["pid".to_string(), "mount".to_string()]
    );
    assert!(spec.root.unwrap().readonly);
}

#[test]
fn rejects_bad_shapes() {
    assert!(matches!(parse_config(b"[]"), Err(OciError::Invalid(_))));
    assert!(matches!(
        parse_config(br#"{"root": {"path": 1}}"#),
        Err(OciError::Invalid(_))
    ));
    assert_eq!(
        parse_config(br#"{"linux": {"namespaces": [{"type": "bogus"}]}}"#).unwrap_err(),
        OciError::Invalid("unknown namespace type")
    );
    let all_ns = parse_config(
        br#"{"linux": {"namespaces": [
            {"type":"pid"},{"type":"uts"},{"type":"mount"},{"type":"ipc"},
            {"type":"network"},{"type":"user"},{"type":"cgroup"},{"type":"time"}
        ]}}"#,
    )
    .unwrap();
    assert_eq!(all_ns.namespaces.len(), 8);
    assert!(all_ns.namespaces.iter().any(|ns| ns == "network"));
    let with_net = parse_config(
        br#"{
            "root": {"path": "rootfs"},
            "process": {"args": ["/x"]},
            "linux": {"namespaces": [{"type": "network"}]}
        }"#,
    )
    .unwrap();
    let plan = compile(&with_net, "net-ns", "/b").unwrap();
    assert_eq!(plan.namespaces, vec![String::from("network")]);
    assert!(matches!(
        parse_config(br#"{"process": {"args": ["/x"], "env": [1]}}"#),
        Err(OciError::Invalid(_))
    ));
    assert!(matches!(
        parse_config(br#"{"root": {"path": "rootfs"}, "process": {"args": ["/x"]}, "mounts": [{"source": "/"}]}"#),
        Err(OciError::Missing("mounts.destination"))
    ));
}

#[test]
fn compiles_minimal_bundle_to_silo_spec() {
    let plan = parse_and_compile(MINIMAL, "demo", "/run/bundle").unwrap();
    assert_eq!(plan.name, "demo");
    assert_eq!(plan.rootfs, "/run/bundle/rootfs");
    assert_eq!(plan.entrypoint, "/run/bundle/rootfs/demo");
    assert_eq!(plan.argv, vec!["/demo".to_string()]);
    assert_eq!(plan.cwd, "/");
    assert_eq!(plan.hostname, "demo");
    assert_eq!(plan.domainname, "");
    assert_eq!(plan.flags, LINUX_ABI_SILO_FLAG);
    assert!(plan.namespaces.is_empty());
}

#[test]
fn compiles_relative_entrypoint_and_nested_cwd() {
    let json = br#"{
      "root": {"path": "rootfs"},
      "process": {"args": ["app"], "cwd": "/work/sub"}
    }"#;
    let plan = parse_and_compile(json, "c", "/b").unwrap();
    assert_eq!(plan.cwd, "/work/sub");
    assert_eq!(plan.entrypoint, "/b/rootfs/work/sub/app");
}

#[test]
fn full_bundle_keeps_metadata_and_mounts() {
    let plan = parse_and_compile(FULL, "full-1", "/srv/bundles/full").unwrap();
    assert_eq!(plan.rootfs, "/srv/bundles/full/rootfs");
    assert_eq!(plan.entrypoint, "/srv/bundles/full/rootfs/bin/sh");
    assert_eq!(plan.hostname, "box");
    assert_eq!(plan.domainname, "lan");
    assert_eq!(plan.cwd, "/work");
    assert_eq!((plan.uid, plan.gid), (1000, 1001));
    assert!(plan.readonly_rootfs);
    assert_eq!(plan.mounts.len(), 2);
    assert!(plan.mounts[0].read_only);
    assert!(!plan.mounts[1].read_only);
    assert_eq!(
        plan.namespaces,
        vec!["pid".to_string(), "mount".to_string()]
    );
    assert_eq!(plan.flags, LINUX_ABI_SILO_FLAG);
}

#[test]
fn rejects_escaping_paths_and_bad_names() {
    let escape = br#"{"root": {"path": "../outside"}, "process": {"args": ["/x"]}}"#;
    assert!(matches!(
        parse_and_compile(escape, "c", "/b"),
        Err(OciError::Invalid("rootfs escapes bundle"))
    ));

    let proc_escape =
        br#"{"root": {"path": "rootfs"}, "process": {"args": ["/../../etc/passwd"]}}"#;
    assert!(matches!(
        parse_and_compile(proc_escape, "c", "/b"),
        Err(OciError::Invalid("entrypoint escapes rootfs"))
    ));

    let rel_cwd_escape =
        br#"{"root": {"path": "rootfs"}, "process": {"args": ["/x"], "cwd": "/.."}}"#;
    assert!(parse_and_compile(rel_cwd_escape, "c", "/b").is_err());

    assert!(matches!(
        parse_and_compile(MINIMAL, "bad/name", "/b"),
        Err(OciError::Invalid("container name characters"))
    ));
    assert!(matches!(
        parse_and_compile(MINIMAL, "", "/b"),
        Err(OciError::Invalid("container name length"))
    ));
    assert!(matches!(
        parse_and_compile(MINIMAL, "c", "relative"),
        Err(OciError::Invalid("path must be absolute"))
    ));
}

#[test]
fn rejects_missing_process_and_empty_args() {
    let no_process = br#"{"root": {"path": "rootfs"}}"#;
    assert_eq!(
        parse_and_compile(no_process, "c", "/b").unwrap_err(),
        OciError::Missing("process")
    );
    let empty_args = br#"{"root": {"path": "rootfs"}, "process": {"args": []}}"#;
    assert_eq!(
        parse_and_compile(empty_args, "c", "/b").unwrap_err(),
        OciError::Missing("process.args")
    );
    let no_root = br#"{"process": {"args": ["/x"]}}"#;
    assert_eq!(
        parse_and_compile(no_root, "c", "/b").unwrap_err(),
        OciError::Missing("root")
    );
}

#[test]
fn compile_accepts_spec_without_process_cwd() {
    let spec =
        parse_config(br#"{"root":{"path":"rootfs"},"process":{"args":["/bin/sh"]}}"#).unwrap();
    let plan = compile(&spec, "sh", "/bundle").unwrap();
    assert_eq!(plan.cwd, "/");
    assert_eq!(plan.entrypoint, "/bundle/rootfs/bin/sh");
}

#[test]
fn hostname_defaults_to_name_and_can_be_overridden() {
    let spec =
        parse_config(br#"{"root":{"path":"rootfs"},"process":{"args":["/x"]},"hostname":"fixed"}"#)
            .unwrap();
    assert_eq!(compile(&spec, "c", "/b").unwrap().hostname, "fixed");
    let spec = parse_config(br#"{"root":{"path":"rootfs"},"process":{"args":["/x"]}}"#).unwrap();
    assert_eq!(compile(&spec, "c", "/b").unwrap().hostname, "c");
}

#[test]
fn parses_linux_resources_limits() {
    let spec = parse_config(
        br#"{
                "root": {"path": "rootfs"},
                "process": {"args": ["/x"]},
                "linux": {
                    "namespaces": [{"type": "cgroup"}],
                    "cgroupsPath": "parent/child",
                    "resources": {
                        "memory": {"limit": 134217728, "reservation": 16777216},
                        "cpu": {"shares": 1024, "quota": 50000, "period": 100000},
                        "pids": {"limit": 64}
                    }
                }
            }"#,
    )
    .unwrap();
    assert_eq!(spec.resources.mem_max, 128 * 1024 * 1024);
    assert_eq!(spec.resources.mem_min, 16 * 1024 * 1024);
    assert_eq!(spec.resources.cpu_shares, 1024);
    assert_eq!(spec.resources.cpu_quota_us, 50_000);
    assert_eq!(spec.resources.cpu_period_us, 100_000);
    assert_eq!(spec.resources.max_tasks, 64);
    let plan = compile(&spec, "cg", "/b").unwrap();
    assert_eq!(plan.resources, spec.resources);
    assert_eq!(plan.cgroups_path.as_deref(), Some("/parent/child"));
    assert_eq!(plan.namespaces, vec![String::from("cgroup")]);

    let bad = br#"{
            "root": {"path": "rootfs"},
            "process": {"args": ["/x"]},
            "linux": {"resources": {"memory": {"limit": 1, "reservation": 2}}}
        }"#;
    assert!(parse_config(bad).is_err());
    let bad_cpu = br#"{
            "root": {"path": "rootfs"},
            "process": {"args": ["/x"]},
            "linux": {"resources": {"cpu": {"quota": 1000}}}
        }"#;
    assert!(parse_config(bad_cpu).is_err());
}
#[test]
fn parses_linux_seccomp_profile_and_rejects_bad_actions() {
    let ok = parse_config(
        br#"{
                "linux": {
                    "seccomp": {
                        "defaultAction": "SCMP_ACT_ERRNO",
                        "architectures": ["SCMP_ARCH_X86_64"],
                        "syscalls": [
                            {"names": ["read", "write"], "action": "SCMP_ACT_ALLOW"},
                            {"names": ["getpid"], "action": "SCMP_ACT_KILL_PROCESS"}
                        ]
                    }
                }
            }"#,
    )
    .unwrap();
    let sc = ok.seccomp.expect("seccomp profile");
    assert_eq!(sc.default_action, "SCMP_ACT_ERRNO");
    assert_eq!(sc.rules.len(), 2);
    assert_eq!(
        sc.rules[0].names,
        vec!["read".to_string(), "write".to_string()]
    );
    assert_eq!(sc.rules[1].action, "SCMP_ACT_KILL_PROCESS");
    assert!(
        parse_config(br#"{"linux": {"seccomp": {"defaultAction": "SCMP_ACT_BOGUS"}}}"#).is_err()
    );
    assert!(parse_config(
            br#"{"linux": {"seccomp": {"defaultAction": "SCMP_ACT_ERRNO", "syscalls": [{"names": ["read"], "action": "BAD"}]}}}"#
        )
        .is_err());
    assert!(parse_config(
            br#"{"linux": {"seccomp": {"defaultAction": "SCMP_ACT_ERRNO", "syscalls": [{"names": [], "action": "SCMP_ACT_ALLOW"}]}}}"#
        )
        .is_err());
}

#[test]
fn parses_user_namespace_id_mappings_and_rejects_bad_ranges() {
    let spec = parse_config(
        br#"{
            "root": {"path": "rootfs"},
            "process": {"args": ["/x"]},
            "linux": {
                "namespaces": [{"type": "user"}],
                "uidMappings": [
                    {"containerID": 0, "hostID": 1000, "size": 1},
                    {"containerID": 1000, "hostID": 5000, "size": 10}
                ],
                "gidMappings": [
                    {"containerID": 0, "hostID": 2000, "size": 1}
                ]
            }
        }"#,
    )
    .unwrap();
    assert_eq!(spec.uid_mappings.len(), 2);
    assert_eq!(spec.uid_mappings[0].container_id, 0);
    assert_eq!(spec.uid_mappings[0].host_id, 1000);
    assert_eq!(spec.uid_mappings[1].size, 10);
    assert_eq!(spec.gid_mappings.len(), 1);
    assert_eq!(spec.gid_mappings[0].host_id, 2000);
    let plan = compile(&spec, "userns", "/b").unwrap();
    assert_eq!(plan.uid_mappings, spec.uid_mappings);
    assert_eq!(plan.gid_mappings, spec.gid_mappings);

    let zero_size = br#"{
        "linux": {"uidMappings": [{"containerID": 0, "hostID": 1000, "size": 0}]}
    }"#;
    assert!(parse_config(zero_size).is_err());
    let overlap = br#"{
        "linux": {"uidMappings": [
            {"containerID": 0, "hostID": 1000, "size": 10},
            {"containerID": 5, "hostID": 2000, "size": 10}
        ]}
    }"#;
    assert!(parse_config(overlap).is_err());
    let overflow = br#"{
        "linux": {"gidMappings": [{"containerID": 4294967295, "hostID": 0, "size": 2}]}
    }"#;
    assert!(parse_config(overflow).is_err());
    let missing = br#"{
        "linux": {"uidMappings": [{"containerID": 0, "size": 1}]}
    }"#;
    assert!(parse_config(missing).is_err());
}

#[test]
fn parses_and_normalizes_cgroups_path() {
    let spec = parse_config(
        br#"{
            "root": {"path": "rootfs"},
            "process": {"args": ["/x"]},
            "linux": {"cgroupsPath": "parent/child"}
        }"#,
    )
    .unwrap();
    assert_eq!(spec.cgroups_path.as_deref(), Some("/parent/child"));
    let plan = compile(&spec, "cgexp", "/b").unwrap();
    assert_eq!(plan.cgroups_path.as_deref(), Some("/parent/child"));

    let root = parse_config(br#"{"linux": {"cgroupsPath": "/"}}"#).unwrap();
    assert_eq!(root.cgroups_path.as_deref(), Some("/"));
    assert!(parse_config(br#"{"linux": {"cgroupsPath": "../escape"}}"#).is_err());
    assert!(parse_config(br#"{"linux": {"cgroupsPath": "/a//b"}}"#).is_err());
    assert!(parse_config(br#"{"linux": {"cgroupsPath": "/a/"}}"#).is_err());
    let deep = format!(
        r#"{{"linux": {{"cgroupsPath": "{}"}}}}"#,
        (0..17).map(|i| format!("n{i}")).collect::<Vec<_>>().join("/")
    );
    assert!(parse_config(deep.as_bytes()).is_err());
    assert!(parse_config(br#"{"linux": {"cgroupsPath": 42}}"#).is_err());
}
