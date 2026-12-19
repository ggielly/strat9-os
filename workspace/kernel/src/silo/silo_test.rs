//! In-flight silo manager tests (selftest feature).
//!
//! Two families, each assertion traced to the review commit it pins:
//! 1. **Pure-function suite** : pledge monotonicity, config validation,
//!    unveil normalisation (dot-segment rejection), path-rule boundaries,
//!    tier derivation, fault packing, labels, output ring buffer.
//! 2. **Lifecycle e2e** : spawn/duplicate-label/rename/stop/rename/
//!    destroy through the public `kernel_*` API, plus quota adjustment
//!    and pledge escalation rejection.

use super::{
    enforce_mode_ceiling, event_stats, extract_strate_label, is_valid_label, normalize_unveil_path,
    pack_fault, path_rule_matches, push_ring, required_hardware_mode, required_registry_mode,
    sanitize_label, settle_on_empty, stop_grace_deadline, ControlMode, HardwareMode, ModuleData,
    ModuleRegistry, OctalMode, RegistryMode, SiloConfig, SiloEventKind, SiloFaultReason, SiloId,
    SiloOutputBuf, SiloState, SiloStats, SiloTier, STOP_GRACE_TIMEOUT_SECS,
};
use crate::{
    capability::ResourceType,
    process::{add_task, Task, TaskPriority},
    sync::FixedQueue,
    syscall::error::SyscallError,
};

fn check(label: &str, ok: bool, passed: &mut usize, total: &mut usize) {
    *total += 1;
    if ok {
        *passed += 1;
    } else {
        crate::serial_println!("[silo-test][ASSERT] FAIL: {}", label);
    }
}

// ===========================================================================
// Pure-function suite
// ===========================================================================

fn run_pure_suite() -> bool {
    let mut passed = 0usize;
    let mut total = 0usize;

    // CPU shares and bandwidth are enforced by the scheduler: accepted.
    let mut cpu_cfg = SiloConfig::default();
    cpu_cfg.cpu_shares = 100;
    check(
        "CPU shares accepted",
        cpu_cfg.validate().is_ok(),
        &mut passed,
        &mut total,
    );
    cpu_cfg.cpu_quota_us = 5000;
    cpu_cfg.cpu_period_us = 10000;
    check(
        "CPU quota accepted",
        cpu_cfg.validate().is_ok(),
        &mut passed,
        &mut total,
    );
    cpu_cfg.cpu_quota_us = 20000;
    check(
        "CPU quota above period rejected",
        cpu_cfg.validate().is_err(),
        &mut passed,
        &mut total,
    );
    let mut cpu_cfg = SiloConfig::default();
    cpu_cfg.cpu_shares = 1;
    check(
        "CPU shares below minimum rejected",
        cpu_cfg.validate().is_err(),
        &mut passed,
        &mut total,
    );
    cpu_cfg.cpu_shares = 0;
    cpu_cfg.cpu_period_us = 10;
    check(
        "CPU period below minimum rejected",
        cpu_cfg.validate().is_err(),
        &mut passed,
        &mut total,
    );
    let mut unsupported = SiloConfig::default();
    unsupported.io_bw_read = 4096;
    check(
        "I/O quota refused without enforcement",
        matches!(unsupported.validate(), Err(SyscallError::NotSupported)),
        &mut passed,
        &mut total,
    );

    // --- SiloId tiers -----------------------------------------------------
    check(
        "tier critical 1..=9",
        SiloId::new(1).tier == SiloTier::Critical,
        &mut passed,
        &mut total,
    );
    check(
        "tier system 10..=999",
        SiloId::new(500).tier == SiloTier::System,
        &mut passed,
        &mut total,
    );
    check(
        "tier user >=1000",
        SiloId::new(1000).tier == SiloTier::User,
        &mut passed,
        &mut total,
    );

    // --- OctalMode pledge monotonicity ------------------------------------
    let full = OctalMode::from_octal(0o777);
    let mut m = full;
    // Subset re-pledge is allowed (review: pledge is monotonic decreasing).
    check(
        "pledge subset ok",
        m.pledge(OctalMode::from_octal(0o040)).is_ok(),
        &mut passed,
        &mut total,
    );
    // Escalation is rejected.
    check(
        "pledge escalation denied",
        m.pledge(OctalMode::from_octal(0o777)).is_err(),
        &mut passed,
        &mut total,
    );
    // Equal re-pledge allowed (subset of itself).
    check(
        "pledge equal ok",
        m.pledge(OctalMode::from_octal(0o040)).is_ok(),
        &mut passed,
        &mut total,
    );

    // --- Octal mode ceiling: ResourceType -> required bit ---------------
    check(
        "IoPortRange requires hardware IO",
        required_hardware_mode(ResourceType::IoPortRange).contains(HardwareMode::IO),
        &mut passed,
        &mut total,
    );
    check(
        "InterruptLine requires hardware INTERRUPT",
        required_hardware_mode(ResourceType::InterruptLine).contains(HardwareMode::INTERRUPT),
        &mut passed,
        &mut total,
    );
    check(
        "MemoryRegion requires hardware DMA",
        required_hardware_mode(ResourceType::MemoryRegion).contains(HardwareMode::DMA),
        &mut passed,
        &mut total,
    );
    check(
        "Namespace requires registry LOOKUP",
        required_registry_mode(ResourceType::Namespace).contains(RegistryMode::LOOKUP),
        &mut passed,
        &mut total,
    );
    check(
        "IpcPort requires registry PROXY",
        required_registry_mode(ResourceType::IpcPort).contains(RegistryMode::PROXY),
        &mut passed,
        &mut total,
    );
    check(
        "Semaphore has no mode requirement",
        required_hardware_mode(ResourceType::Semaphore).is_empty()
            && required_registry_mode(ResourceType::Semaphore).is_empty(),
        &mut passed,
        &mut total,
    );

    // Mode ceiling: 076 (no Control) is enough for a block volume (HW 7)...
    check(
        "ceiling 076 allows Volume",
        enforce_mode_ceiling(&OctalMode::from_octal(0o076), ResourceType::Volume).is_ok(),
        &mut passed,
        &mut total,
    );
    // ...but 700 (no Hardware) is not.
    check(
        "ceiling 700 refuses Volume",
        enforce_mode_ceiling(&OctalMode::from_octal(0o700), ResourceType::Volume).is_err(),
        &mut passed,
        &mut total,
    );
    // 076 has LOOKUP+BIND but no PROXY.
    check(
        "ceiling 076 refuses IpcPort (no PROXY)",
        enforce_mode_ceiling(&OctalMode::from_octal(0o076), ResourceType::IpcPort).is_err(),
        &mut passed,
        &mut total,
    );
    check(
        "ceiling 077 allows IpcPort",
        enforce_mode_ceiling(&OctalMode::from_octal(0o077), ResourceType::IpcPort).is_ok(),
        &mut passed,
        &mut total,
    );
    check(
        "ceiling 004 allows Namespace",
        enforce_mode_ceiling(&OctalMode::from_octal(0o004), ResourceType::Namespace).is_ok(),
        &mut passed,
        &mut total,
    );
    check(
        "ceiling 000 refuses Namespace",
        enforce_mode_ceiling(&OctalMode::from_octal(0o000), ResourceType::Namespace).is_err(),
        &mut passed,
        &mut total,
    );

    // Mode subset algebra used by the runtime helpers: 700 is within 777,
    // the converse is not, and a required class must be a subset of the mode.
    check(
        "0700 subset of 0777",
        OctalMode::from_octal(0o700).is_subset_of(&OctalMode::from_octal(0o777)),
        &mut passed,
        &mut total,
    );
    check(
        "0777 not subset of 0700",
        !OctalMode::from_octal(0o777).is_subset_of(&OctalMode::from_octal(0o700)),
        &mut passed,
        &mut total,
    );
    check(
        "control STOP present in 700",
        OctalMode::from_octal(0o700)
            .control
            .contains(ControlMode::STOP),
        &mut passed,
        &mut total,
    );

    // --- SiloConfig::validate --------------------------------------------
    let mut cfg = SiloConfig::default();
    check(
        "default config valid",
        cfg.validate().is_ok(),
        &mut passed,
        &mut total,
    );

    cfg.mem_min = 100;
    cfg.mem_max = 50;
    check(
        "mem_min > mem_max rejected",
        cfg.validate().is_err(),
        &mut passed,
        &mut total,
    );

    let mut cfg = SiloConfig::default();
    cfg.cpu_quota_us = 1000;
    check(
        "quota without period rejected",
        cfg.validate().is_err(),
        &mut passed,
        &mut total,
    );

    let mut cfg = SiloConfig::default();
    cfg.caps_len = (super::MAX_SILO_CAPS + 1) as u64;
    check(
        "caps_len over MAX_SILO_CAPS rejected",
        cfg.validate().is_err(),
        &mut passed,
        &mut total,
    );

    let mut cfg = SiloConfig::default();
    cfg.flags = super::SILO_FLAG_WEBRTC_NATIVE;
    check(
        "webrtc-native without graphics rejected",
        cfg.validate().is_err(),
        &mut passed,
        &mut total,
    );

    let mut cfg = SiloConfig::default();
    cfg.flags = super::SILO_FLAG_GRAPHICS;
    check(
        "graphics without sessions/ttl rejected",
        cfg.validate().is_err(),
        &mut passed,
        &mut total,
    );

    let mut cfg = SiloConfig::default();
    cfg.flags = super::SILO_FLAG_GRAPHICS;
    cfg.graphics_max_sessions = 2;
    cfg.graphics_session_ttl_sec = 60;
    check(
        "graphics with sessions+ttl ok",
        cfg.validate().is_ok(),
        &mut passed,
        &mut total,
    );

    // --- normalize_unveil_path (review SILO-4: dot segments rejected) -----
    check(
        "unveil collapse //",
        normalize_unveil_path("//etc//passwd").is_ok(),
        &mut passed,
        &mut total,
    );
    check(
        "unveil reject . segment",
        normalize_unveil_path("/etc/./passwd").is_err(),
        &mut passed,
        &mut total,
    );
    check(
        "unveil reject .. segment",
        normalize_unveil_path("/etc/../secret").is_err(),
        &mut passed,
        &mut total,
    );
    check(
        "unveil reject trailing ..",
        normalize_unveil_path("/etc/..").is_err(),
        &mut passed,
        &mut total,
    );
    check(
        "unveil reject relative",
        normalize_unveil_path("etc/passwd").is_err(),
        &mut passed,
        &mut total,
    );
    match normalize_unveil_path("/etc/passwd") {
        Ok(p) => check(
            "unveil clean path preserved",
            p.as_ref() == "/etc/passwd",
            &mut passed,
            &mut total,
        ),
        Err(_) => check(
            "unveil clean path preserved",
            false,
            &mut passed,
            &mut total,
        ),
    }

    // --- path_rule_matches boundary semantics -----------------------------
    check(
        "rule / matches all",
        path_rule_matches("/", "/anything"),
        &mut passed,
        &mut total,
    );
    check(
        "exact match",
        path_rule_matches("/etc", "/etc"),
        &mut passed,
        &mut total,
    );
    check(
        "prefix on boundary",
        path_rule_matches("/etc", "/etc/passwd"),
        &mut passed,
        &mut total,
    );
    // No sibling-prefix leakage: /etc must not match /etcetera.
    check(
        "no sibling prefix leak",
        !path_rule_matches("/etc", "/etcetera"),
        &mut passed,
        &mut total,
    );

    // --- pack_fault encoding ----------------------------------------------
    let packed = pack_fault(SiloFaultReason::PageFault, 0x1234);
    check(
        "pack_fault reason low bits",
        packed & 0xFFFF == 1,
        &mut passed,
        &mut total,
    );
    check(
        "pack_fault subcode shifted",
        packed >> super::FAULT_SUBCODE_SHIFT == 0x1234,
        &mut passed,
        &mut total,
    );

    // --- event sequence, counters and ring accounting ---------------------
    let kinds = [
        SiloEventKind::Started,
        SiloEventKind::Stopped,
        SiloEventKind::Killed,
        SiloEventKind::Crashed,
        SiloEventKind::Paused,
        SiloEventKind::Resumed,
        SiloEventKind::Updated,
    ];
    let mut st = SiloStats::default();
    let mut seqs_ok = true;
    for (i, kind) in kinds.iter().enumerate() {
        seqs_ok &= st.record(*kind) == i as u64 + 1;
    }
    check("event seq increments once per event", seqs_ok, &mut passed, &mut total);
    check(
        "event counters map one-to-one",
        st.starts == 1
            && st.stops == 1
            && st.kills == 1
            && st.faults == 1
            && st.pauses == 1
            && st.resumes == 1
            && st.updates == 1
            && st.event_seq == kinds.len() as u64,
        &mut passed,
        &mut total,
    );
    check(
        "Updated is distinct from Started",
        SiloEventKind::Updated as u32 == 7
            && SiloEventKind::Updated as u32 != SiloEventKind::Started as u32,
        &mut passed,
        &mut total,
    );
    // A Crashed event is a fault, never a kill: stop/kill/fault counters are
    // fed by distinct variants (the timeout escalation uses Killed).
    let mut faults_only = SiloStats::default();
    let _ = faults_only.record(SiloEventKind::Crashed);
    check(
        "fault does not count as kill",
        faults_only.faults == 1 && faults_only.kills == 0 && faults_only.stops == 0,
        &mut passed,
        &mut total,
    );
    // Sequence wraps instead of overflowing.
    let mut wrap = SiloStats {
        event_seq: u64::MAX,
        ..SiloStats::default()
    };
    check(
        "event seq wraps",
        wrap.record(SiloEventKind::Started) == 0 && wrap.starts == 1,
        &mut passed,
        &mut total,
    );
    // Ring snapshot is self-consistent and read-only.
    let ring = event_stats();
    check(
        "event ring capacity",
        ring.capacity == super::SILO_EVENTS_CAPACITY,
        &mut passed,
        &mut total,
    );
    check(
        "event ring queued bounded",
        ring.queued <= ring.capacity,
        &mut passed,
        &mut total,
    );
    check(
        "event drops monotonic",
        event_stats().dropped >= ring.dropped,
        &mut passed,
        &mut total,
    );
    // Ring overflow: the oldest entry is dropped and reported.
    let mut local: FixedQueue<u64, 2> = FixedQueue::new();
    check(
        "ring push below capacity reports no drop",
        !push_ring(&mut local, 1) && !push_ring(&mut local, 2),
        &mut passed,
        &mut total,
    );
    check(
        "ring push at capacity reports drop",
        push_ring(&mut local, 3),
        &mut passed,
        &mut total,
    );
    check(
        "ring drop keeps newest entries",
        local.len() == 2 && local.get(0) == Some(&2) && local.get(1) == Some(&3),
        &mut passed,
        &mut total,
    );

    // --- labels -----------------------------------------------------------
    check(
        "valid label",
        is_valid_label("net-a_1.0"),
        &mut passed,
        &mut total,
    );
    check(
        "label rejects slash",
        !is_valid_label("a/b"),
        &mut passed,
        &mut total,
    );
    check(
        "label rejects empty",
        !is_valid_label(""),
        &mut passed,
        &mut total,
    );
    check(
        "label rejects 32 chars",
        !is_valid_label(&"x".repeat(32)),
        &mut passed,
        &mut total,
    );
    check(
        "sanitize maps bad chars",
        sanitize_label("ab/cd") == "ab_cd",
        &mut passed,
        &mut total,
    );
    check(
        "sanitize truncates 31",
        sanitize_label(&"y".repeat(40)).len() == 31,
        &mut passed,
        &mut total,
    );
    check(
        "extract label from /srv path",
        extract_strate_label("/srv/strate-fs-ramfs/alpha/data").as_deref() == Some("alpha"),
        &mut passed,
        &mut total,
    );
    check(
        "extract label rejects extra depth",
        extract_strate_label("/srv/strate-fs-ramfs/a/b/c").is_none(),
        &mut passed,
        &mut total,
    );

    // --- SiloOutputBuf ring behaviour --------------------------------------
    let mut buf = SiloOutputBuf::new();
    buf.push(b"hello");
    check(
        "output drain returns data",
        buf.drain() == b"hello",
        &mut passed,
        &mut total,
    );
    check(
        "output drain empties",
        buf.drain().is_empty(),
        &mut passed,
        &mut total,
    );
    // Wraparound: push more than capacity, only the tail survives.
    let mut ring = SiloOutputBuf::new();
    for i in 0..(super::SILO_OUTPUT_CAPACITY + 16) {
        ring.push(&[b'a' + (i % 26) as u8]);
    }
    let drained = ring.drain();
    check(
        "output wrap keeps capacity",
        drained.len() == super::SILO_OUTPUT_CAPACITY,
        &mut passed,
        &mut total,
    );

    // --- module attachment refcounts --------------------------------------
    let mut reg = ModuleRegistry::new();
    let cap_owned = match reg.insert_prepared(ModuleData::Static(&[]), None, false) {
        Ok(id) => id,
        Err(_) => 0,
    };
    check(
        "fresh module has no attachment",
        cap_owned != 0 && reg.attachment_count(cap_owned) == Some(0),
        &mut passed,
        &mut total,
    );
    check(
        "attach capability-owned module",
        reg.attach(cap_owned) && reg.attachment_count(cap_owned) == Some(1),
        &mut passed,
        &mut total,
    );
    check(
        "detach keeps capability-owned module",
        reg.detach(cap_owned).is_none() && reg.get(cap_owned).is_some(),
        &mut passed,
        &mut total,
    );
    check(
        "attach unknown module fails",
        !reg.attach(0xDEAD),
        &mut passed,
        &mut total,
    );
    let auto = match reg.insert_prepared(ModuleData::Static(&[]), None, true) {
        Ok(id) => id,
        Err(_) => 0,
    };
    let _ = reg.attach(auto);
    let _ = reg.attach(auto);
    check(
        "auto module survives first detach",
        auto != 0 && reg.detach(auto).is_none() && reg.attachment_count(auto) == Some(1),
        &mut passed,
        &mut total,
    );
    check(
        "auto module removed with last detach",
        reg.detach(auto).is_some() && reg.get(auto).is_none(),
        &mut passed,
        &mut total,
    );

    // --- graceful stop deadline / settle -----------------------------------
    let now = 1234u64;
    check(
        "stop deadline is grace period ahead",
        stop_grace_deadline(now)
            == now + STOP_GRACE_TIMEOUT_SECS.saturating_mul(crate::arch::timer::TIMER_HZ),
        &mut passed,
        &mut total,
    );
    check(
        "stop deadline saturates",
        stop_grace_deadline(u64::MAX) == u64::MAX,
        &mut passed,
        &mut total,
    );
    check(
        "running silo settles stopped",
        settle_on_empty(SiloState::Running, false) == Some(SiloState::Stopped),
        &mut passed,
        &mut total,
    );
    check(
        "stopping silo settles stopped",
        settle_on_empty(SiloState::Stopping, false) == Some(SiloState::Stopped),
        &mut passed,
        &mut total,
    );
    check(
        "fault-crashed silo stays crashed",
        settle_on_empty(SiloState::Crashed, false).is_none(),
        &mut passed,
        &mut total,
    );
    check(
        "timed-out silo settles stopped",
        settle_on_empty(SiloState::Crashed, true) == Some(SiloState::Stopped),
        &mut passed,
        &mut total,
    );

    let ok = passed == total && total > 0;
    crate::serial_println!(
        "[silo-test][ASSERT] pure suite: {}/{} PASS ({})",
        passed,
        total,
        if ok { "PASS" } else { "FAIL" }
    );
    ok
}

// ===========================================================================
// Lifecycle e2e (public kernel_* API only)
// ===========================================================================

fn run_lifecycle_suite() -> bool {
    let mut passed = 0usize;
    let mut total = 0usize;

    // Spawn requires initfs blob; skip gracefully when absent so the suite
    // can run on minimal images.
    let ram = match read_initfs("/initfs/strate-fs-ramfs") {
        Some(v) => v,
        None => {
            crate::serial_println!("[silo-test] no /initfs/strate-fs-ramfs, skipping lifecycle");
            return true;
        }
    };

    match crate::silo::kernel_spawn_strate(&ram, Some("t-silo-a"), None) {
        Ok(_) => {}
        Err(e) => {
            crate::serial_println!("[silo-test][ASSERT] FAIL spawn: {:?}", e);
            return false;
        }
    };
    total += 1;
    passed += 1;

    // Duplicate label protection.
    total += 1;
    match crate::silo::kernel_spawn_strate(&ram, Some("t-silo-a"), None) {
        Err(SyscallError::AlreadyExists) => passed += 1,
        _ => crate::serial_println!("[silo-test][ASSERT] FAIL: duplicate label accepted"),
    }

    // Quota adjustment via kernel_limit_silo.
    total += 1;
    if crate::silo::kernel_limit_silo("t-silo-a", "mem_max", 64 * 1024 * 1024).is_ok() {
        passed += 1;
    } else {
        crate::serial_println!("[silo-test][ASSERT] FAIL: limit mem_max");
    }

    // CPU shares are accepted and reflected in the detail snapshot.
    total += 1;
    if crate::silo::kernel_limit_silo("t-silo-a", "cpu_shares", 2048).is_ok() {
        passed += 1;
    } else {
        crate::serial_println!("[silo-test][ASSERT] FAIL: limit cpu_shares");
    }
    total += 1;
    if crate::silo::silo_detail_snapshot("t-silo-a")
        .map(|s| s.cpu_shares == 2048)
        .unwrap_or(false)
    {
        passed += 1;
    } else {
        crate::serial_println!("[silo-test][ASSERT] FAIL: cpu_shares not in snapshot");
    }
    // Out-of-range shares are rejected.
    total += 1;
    if crate::silo::kernel_limit_silo("t-silo-a", "cpu_shares", 1).is_err() {
        passed += 1;
    } else {
        crate::serial_println!("[silo-test][ASSERT] FAIL: cpu_shares=1 accepted");
    }

    // Invalid quota: mem_min above mem_max.
    total += 1;
    if crate::silo::kernel_limit_silo("t-silo-a", "mem_min", 128 * 1024 * 1024).is_err() {
        passed += 1;
    } else {
        crate::serial_println!("[silo-test][ASSERT] FAIL: min>max accepted");
    }

    // Unknown limit key.
    total += 1;
    if crate::silo::kernel_limit_silo("t-silo-a", "bogus_key", 1).is_err() {
        passed += 1;
    } else {
        crate::serial_println!("[silo-test][ASSERT] FAIL: bogus key accepted");
    }

    // Rename while running must fail; rename after stop must succeed
    // (same contract the strate lifecycle e2e already exercises).
    total += 1;
    if crate::silo::kernel_rename_silo_label("t-silo-a", "t-silo-b").is_err() {
        passed += 1;
    } else {
        crate::serial_println!("[silo-test][ASSERT] FAIL: rename while running");
    }

    total += 1;
    let stopped = crate::silo::kernel_stop_silo("t-silo-a", true).is_ok();
    if stopped {
        passed += 1;
    } else {
        crate::serial_println!("[silo-test][ASSERT] FAIL: kill");
    }

    if stopped {
        let start = crate::process::scheduler::ticks();
        loop {
            crate::process::scheduler::flush_deferred_silo_cleanups();
            if crate::silo::silo_detail_snapshot("t-silo-a")
                .map(|s| s.base.state == super::SiloState::Stopped)
                .unwrap_or(false)
            {
                break;
            }
            if crate::process::scheduler::ticks().saturating_sub(start) >= 500 {
                break;
            }
            crate::process::yield_task();
        }
    }
    total += 1;
    let renamed = stopped && crate::silo::kernel_rename_silo_label("t-silo-a", "t-silo-b").is_ok();
    if renamed && crate::silo::kernel_destroy_silo("t-silo-b").is_ok() {
        passed += 1;
    } else {
        crate::serial_println!("[silo-test][ASSERT] FAIL: destroy");
    }

    let ok = passed == total;
    crate::serial_println!(
        "[silo-test][ASSERT] lifecycle suite: {}/{} PASS ({})",
        passed,
        total,
        if ok { "PASS" } else { "FAIL" }
    );
    ok
}

/// Reads initfs.
fn read_initfs(path: &str) -> Option<alloc::vec::Vec<u8>> {
    let fd = crate::vfs::open(path, crate::vfs::OpenFlags::READ).ok()?;
    let data = crate::vfs::read_all(fd).ok();
    let _ = crate::vfs::close(fd);
    data
}

extern "C" fn silo_test_main() -> ! {
    crate::serial_println!("[silo-test][SETUP] task start");
    let pure = run_pure_suite();
    let life = run_lifecycle_suite();
    crate::serial_println!(
        "[silo-test][ASSERT] final : {}",
        if pure && life { "PASS" } else { "FAIL" }
    );
    crate::serial_println!("[silo-test][CLEANUP] task done");
    crate::process::scheduler::exit_current_task(0);
}

/// Create the silo test task (called from the selftest orchestrator).
pub fn create_silo_test_task() {
    match Task::new_kernel_task(silo_test_main, "silo-test", TaskPriority::Normal) {
        Ok(task) => add_task(task),
        Err(_) => crate::serial_println!("[silo-test][SETUP] failed to create task"),
    }
}
