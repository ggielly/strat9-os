//! Static regression contracts for the s9vm KVM gate and its CI wiring.
//!
//! These checks deliberately do not launch QEMU. Runtime virtualization is
//! covered only by the blocking `s9vm-kvm` CI job on a nested-VT-x runner.

const HARNESS: &str = include_str!("../../../tools/scripts/qemu-s9vm.py");
const MAKEFILE: &str = include_str!("../../../Makefile.toml");
const GITLAB_CI: &str = include_str!("../../../.gitlab-ci.yml");
const GUEST_CONTRACT: &str = include_str!("s9vm_guest_virtio_contract.rs");
const KERNEL_MODULE: &str = include_str!("kernel/mod.rs");

/// Normalises CRLF checkouts (Windows) to LF before the `\n`-anchored checks.
fn lf(source: &str) -> String {
    source.replace("\r\n", "\n")
}

fn toml_task<'a>(source: &'a str, name: &str) -> &'a str {
    let header = format!("[tasks.{name}]\n");
    let rest = source.split_once(&header).expect("task missing").1;
    let end = rest.find("\n[").unwrap_or(rest.len());
    &rest[..end]
}

fn ci_job<'a>(source: &'a str, name: &str) -> &'a str {
    let header = format!("{name}:\n");
    let rest = source.split_once(&header).expect("CI job missing").1;
    rest.split("\n\n").next().expect("empty CI job")
}

#[test]
fn guest_contract_uses_a_file_backed_kernel_module() {
    let contract = lf(GUEST_CONTRACT);
    assert!(contract.contains("\nmod kernel;\n"));
    assert!(!contract.contains("mod kernel {"));
    for module in ["virtio", "virtio_blk", "virtio_console", "virtio_net"] {
        assert!(KERNEL_MODULE.contains(&format!(
            "#[path = \"../../../kernel/src/s9vm/{module}.rs\"]"
        )));
    }
}

#[test]
fn kvm_gate_never_silently_falls_back_from_explicit_kvm() {
    assert!(HARNESS.contains("host,+vmx"));
    assert!(HARNESS.contains("qemu64"));
    assert!(HARNESS.contains("\"/dev/kvm\""));
    assert!(HARNESS.contains("GenuineIntel"));
    assert!(HARNESS.contains("nested VT-x gate requires --accel kvm"));
    assert!(HARNESS.contains("choices=(\"auto\", \"kvm\", \"tcg\")"));
    assert!(HARNESS.contains("\"-display\""));
    assert!(HARNESS.contains("\"none\""));
}

#[test]
fn kvm_gate_requires_every_selftest_pass_marker() {
    assert!(HARNESS.contains(r"\[s9vm\] ready \([0-9]+ CPU activated\)"));
    assert!(HARNESS.contains("PASS_MARKERS = ("));
    assert!(HARNESS.contains("all(_search(text, m) for m in markers)"));
    for marker in [
        r"\[s9vm\] selftest PASS:",
        r"\[s9vm\] consoletest PASS:",
        r"\[s9vm\] nettest PASS:",
        r"\[s9vm\] blktest PASS:",
        r"\[s9vm\] irqtest PASS:",
        r"\[s9vm\] loadertest PASS:",
        r"\[s9vm\] acpitest PASS:",
        r"\[s9vm\] guestostest PASS:",
        r"\[s9vm\] smptest PASS:",
        r"\[s9vm-vmm\] RESULT: PASS",
    ] {
        assert!(
            HARNESS.contains(marker),
            "missing marker contract: {marker}"
        );
    }
    assert!(HARNESS.contains("VMM_NON_PASS_MARKER"));
    assert!(HARNESS.contains("STOP-TIMEOUT"));
    assert!(HARNESS.contains("finally:"));
    assert!(HARNESS.contains("shutil.rmtree"));
}

#[test]
fn make_task_builds_the_iso_before_the_kvm_gate() {
    let makefile = lf(MAKEFILE);
    let task = toml_task(&makefile, "test-s9vm-kvm");
    assert!(task.contains("dependencies = [\"s9vm-iso\"]"));
    assert!(task.contains("python3 tools/scripts/qemu-s9vm.py --iso build/s9vm-test-uefi.iso"));
    assert!(!makefile.contains("qemu-s9vm-kvm.sh"));
}

#[test]
fn ci_kvm_job_is_blocking_nested_and_keeps_logs() {
    let ci = lf(GITLAB_CI);
    let job = ci_job(&ci, "s9vm-kvm");
    assert!(job.contains("stage: test-qemu"));
    assert!(job.contains("tags: [qemu, kvm, nested-vt-x]"));
    assert!(job.contains("allow_failure: false"));
    assert!(job.contains("S9VM_REQUIRE_NESTED: \"1\""));
    assert!(job.contains("cargo make test-s9vm-kvm"));
    assert!(job.contains("build/s9vm-kvm.log"));
    assert!(job.contains("build/s9vm-kvm.log.qemu"));
    assert!(job.contains("when: always"));
}
