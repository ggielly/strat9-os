/*
 * This file is part of strat9-os.
 *
 * strat9-os is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * strat9-os is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with strat9-os. If not, see <https://www.gnu.org/licenses/>.
 *
 * Website: https://www.strat9-os.org
 * Repository: https://github.com/strat9-os/strat9-os
 *
 * Copyright (C) 2023-26 Guillaume Gielly
 */

#![cfg_attr(not(test), no_std)]
#![cfg_attr(not(test), no_main)]
#![cfg_attr(not(test), feature(alloc_error_handler))]

extern crate alloc;

//
// The boot configuration parser, policy validation and SID allocation live in
// the host-testable `init-config` crate. This file only maps the resulting
// `BootPlan` onto the kernel ABI at the execution boundary. Launching lives in
// `launcher.rs` and child supervision in `supervisor.rs`.
//

use alloc::{string::String, vec::Vec};
#[cfg(not(test))]
use core::{alloc::Layout, panic::PanicInfo};
use init_config::{
    build_plan_with_policy, build_plan_with_reserved_live, merge_overlay, parse_config, BootPlan,
    Diagnostic, PlannedKind, PlannedSilo, PlannedStrate, Policy, Profile, Selection, SiloDef,
};
use strat9_syscall::{
    call,
    data::{
        SiloConfig, SiloGrantDesc, SiloIdMap, SiloLaunch, SiloMountDesc, SiloSeccompRule,
        SILO_GRANT_ACCESS_WRITE, SILO_GRANT_DMA, SILO_GRANT_IRQ, SILO_GRANT_PATH, SILO_GRANT_PCI,
    },
};
mod control;
pub mod fmt;
mod launcher;
mod supervisor;
use fmt::log_u32;

const EAGAIN: usize = 11;
const MAX_READ_BYTES: usize = 64 * 1024 * 1024;
const MAX_READ_EAGAIN: usize = 256;
/// Upper bound for the first `/initfs/init.target` line.
const MAX_SELECTION_SPEC_BYTES: usize = 4096;

// ---------------------------------------------------------------------------
// GLOBAL ALLOCATOR (BUMP + BRK)
// ---------------------------------------------------------------------------

alloc_freelist::define_freelist_brk_allocator!(
    pub struct BumpAllocator;
    brk = strat9_syscall::call::brk;
    heap_max = 64 * 1024 * 1024;
);

#[cfg(not(test))]
#[global_allocator]
static ALLOCATOR: BumpAllocator = BumpAllocator;

#[cfg(not(test))]
#[alloc_error_handler]
/// Implements alloc error.
fn alloc_error(_layout: Layout) -> ! {
    let _ = call::debug_log(b"[init] OOM Fatal\n");
    call::exit(12);
}

// ---------------------------------------------------------------------------
// Utils
// ---------------------------------------------------------------------------

/// Writes `msg` to the kernel debug log.
fn log(msg: &str) {
    let _ = call::debug_log(msg.as_bytes());
}

/// Writes a configuration diagnostic, reproducing the historic log line.
fn log_diagnostic(diagnostic: &Diagnostic) {
    log("[init] ");
    log(&diagnostic.message);
}

/// Reads file.
///
/// Returns an error when the file is larger than [`MAX_READ_BYTES`] instead of
/// silently truncating it: a truncated ELF blob must never reach
/// `SYS_MODULE_LOAD`.
fn read_file(path: &str) -> Result<Vec<u8>, &'static str> {
    let fd = call::openat(0, path, 0x1, 0).map_err(|_| "open failed")?;
    let mut out = Vec::new();

    let mut chunk = [0u8; 8192]; // 8 KiB scratch buffer, keeps the stack small

    let mut eagain = 0usize;
    loop {
        match call::read(fd as usize, &mut chunk) {
            Ok(0) => break,
            Ok(n) if n <= chunk.len() => {
                if n > MAX_READ_BYTES - out.len() {
                    let _ = call::close(fd as usize);
                    log("[init] read_file: file exceeds MAX_READ_BYTES\n");
                    return Err("file too large");
                }
                if out.try_reserve(n).is_err() {
                    let _ = call::close(fd as usize);
                    log("[init] read_file: out of memory\n");
                    return Err("out of memory");
                }
                out.extend_from_slice(&chunk[..n]);
                eagain = 0;
            }
            Ok(_) => {
                let _ = call::close(fd as usize);
                log("[init] read_file: invalid read count\n");
                return Err("read failed");
            }
            Err(e) if e.to_errno() == EAGAIN => {
                eagain += 1;
                if eagain > MAX_READ_EAGAIN {
                    let _ = call::close(fd as usize);
                    return Err("read timeout");
                }
                let _ = call::sched_yield();
            }
            Err(_) => {
                let _ = call::close(fd as usize);
                return Err("read failed");
            }
        }
    }
    let _ = call::close(fd as usize);
    Ok(out)
}

// ---------------------------------------------------------------------------
// CONFIGURATION LOADING
// ---------------------------------------------------------------------------

// Keep the fallback identical to the configuration shipped in the UEFI image.
const DEFAULT_SILO_TOML: &str = include_str!("../../../assets/boot/silo.toml");

/// Parses the embedded default silo config.
fn default_silos() -> init_config::ParsedConfig {
    parse_config(DEFAULT_SILO_TOML)
}

/// Loads the primary silo config, falling back to the embedded defaults.
///
/// The parsed `[policy]` section is returned with the silos so the same
/// admin allowlist and target/profile selection drive the plan and later
/// `reload` calls.
fn load_primary_silos() -> (Vec<SiloDef>, Vec<Diagnostic>, Policy) {
    log("[init] load_primary_silos: begin\n");
    let parsed = match read_file("/initfs/silo.toml") {
        Ok(data_vec) => match core::str::from_utf8(&data_vec) {
            Ok(data_str) => {
                log("[init] load_primary_silos: parse /initfs/silo.toml\n");
                Some(parse_config(data_str))
            }
            Err(_) => {
                log("[init] Invalid UTF-8 in /initfs/silo.toml, using embedded defaults\n");
                None
            }
        },
        Err(_) => {
            log("[init] Missing /initfs/silo.toml, using embedded defaults\n");
            None
        }
    };

    match parsed {
        Some(parsed) if !parsed.silos.is_empty() => {
            log("[init] load_primary_silos: parsed file count=");
            log_u32(parsed.silos.len() as u32);
            log("\n");
            (parsed.silos, parsed.diagnostics, parsed.policy)
        }
        _ => {
            log("[init] Empty or unusable /initfs/silo.toml, using embedded defaults\n");
            let parsed = default_silos();
            log("[init] load_primary_silos: parsed embedded defaults count=");
            log_u32(parsed.silos.len() as u32);
            log("\n");
            (parsed.silos, parsed.diagnostics, parsed.policy)
        }
    }
}

/// Applies `/initfs/init.target` over the configured selection.
///
/// The file's first non-empty line is a `Selection` spec; on any error the
/// configured policy is kept unchanged.
fn apply_init_target(policy: &mut Policy) {
    let data = match read_file("/initfs/init.target") {
        Ok(data) => data,
        Err(_) => return,
    };
    let text = match core::str::from_utf8(&data) {
        Ok(text) => text,
        Err(_) => {
            log("[init] CONFIG ERROR: init.target: invalid UTF-8\n");
            return;
        }
    };
    let spec = text
        .lines()
        .find(|line| !line.trim().is_empty())
        .unwrap_or("")
        .trim();
    if spec.len() > MAX_SELECTION_SPEC_BYTES {
        log("[init] CONFIG ERROR: init.target: line too long\n");
        return;
    }
    match Selection::from_spec(spec) {
        Ok(selection) => {
            policy.selection.profile = selection.profile;
            for name in selection.disabled {
                if !policy.selection.is_disabled(&name) {
                    policy.selection.disabled.push(name);
                }
            }
            log("[init] target=");
            log(policy.selection.profile.as_str());
            log(" disable=");
            log_u32(policy.selection.disabled.len() as u32);
            log("\n");
        }
        Err(e) => {
            log("[init] CONFIG ERROR: init.target: ");
            log(&e);
            log("\n");
        }
    }
}

/// True when the kernel command line explicitly selects a valid boot profile.
fn cmdline_sets_target(cmdline: &str) -> bool {
    cmdline
        .split(|c: char| c == '\0' || c.is_whitespace())
        .any(|token| {
            token
                .strip_prefix("init.target=")
                .is_some_and(|value| Profile::from_name(value).is_some())
        })
}

/// Applies `init.target=` / `init.disable=` from the kernel command line.
///
/// Runs after `/initfs/init.target` so precedence is kernel cmdline >
/// `/initfs/init.target` > `[policy] target`. A kernel `target` overrides only
/// when explicitly present; `disable` lists are always unioned. Unrelated
/// kernel keys are ignored.
fn apply_kernel_cmdline(policy: &mut Policy) {
    let mut buf = [0u8; 2048];
    let n = match call::getcmdline(&mut buf) {
        Ok(n) => n,
        Err(e) => {
            log("[init] cmdline: read failed: ");
            log(e.name());
            log("\n");
            return;
        }
    };
    let len = n.min(buf.len());
    let cmdline = match core::str::from_utf8(&buf[..len]) {
        Ok(text) => text,
        Err(_) => {
            log("[init] cmdline: invalid UTF-8, ignored\n");
            return;
        }
    };

    let selection = Selection::from_kernel_cmdline(cmdline);
    if !cmdline_sets_target(cmdline) && selection.disabled.is_empty() {
        return;
    }
    if cmdline_sets_target(cmdline) {
        policy.selection.profile = selection.profile;
    }
    for name in selection.disabled {
        if !policy.selection.is_disabled(&name) {
            policy.selection.disabled.push(name);
        }
    }
    log("[init] cmdline target=");
    log(policy.selection.profile.as_str());
    log(" disable=");
    log_u32(policy.selection.disabled.len() as u32);
    log("\n");
}

///
/// `live` holds `(sid, name)` of live silos so a reload cannot hand their SID
/// to a newly added silo, while a silo keeping its own fixed SID stays valid.
pub(crate) fn rebuild_plan(live: &[(u32, &str)]) -> BootPlan {
    let (mut silos, mut diagnostics, mut policy) = load_primary_silos();
    // Reload must apply the same override precedence as boot: kernel cmdline >
    // /initfs/init.target > [policy] target. Reading them again also picks up
    // an updated init.target without a reboot.
    apply_init_target(&mut policy);
    apply_kernel_cmdline(&mut policy);
    diagnostics.extend(merge_wasm_test_overlay(&mut silos));
    build_plan_with_reserved_live(silos, diagnostics, policy, live)
}

/// Merges `/initfs/wasm-test.toml` silos that are not already declared.
fn merge_wasm_test_overlay(silos: &mut Vec<SiloDef>) -> Vec<Diagnostic> {
    let data = match read_file("/initfs/wasm-test.toml") {
        Ok(data) => data,
        Err(_) => return Vec::new(),
    };
    let text = match core::str::from_utf8(&data) {
        Ok(text) => text,
        Err(_) => {
            log("[init] Invalid UTF-8 in /initfs/wasm-test.toml, skipping overlay\n");
            return Vec::new();
        }
    };
    let parsed = parse_config(text);
    if parsed.silos.is_empty() {
        return parsed.diagnostics;
    }

    let added = merge_overlay(silos, parsed.silos);
    if added > 0 {
        log("[init] Applied wasm-test overlay silos: ");
        log_u32(added as u32);
        log("\n");
    }
    parsed.diagnostics
}

// ---------------------------------------------------------------------------
// EXECUTION LOGIC
// ---------------------------------------------------------------------------

const SILO_FLAG_ADMIN: u64 = 1 << 0;
const SILO_FLAG_GRAPHICS: u64 = 1 << 1;
const SILO_FLAG_WEBRTC_NATIVE: u64 = 1 << 2;
const SILO_FLAG_GRAPHICS_READ_ONLY: u64 = 1 << 3;
const SILO_FLAG_WEBRTC_TURN_FORCE: u64 = 1 << 4;
const SILO_FLAG_LINUX_ABI: u64 = 1 << 5;

/// Builds the kernel [`SiloConfig`] for one planned silo.
fn build_silo_config(silo: &init_config::PlannedSilo) -> SiloConfig {
    let mut flags = 0u64;
    // The admin policy was already validated: only SYS may request it.
    if silo.admin {
        flags |= SILO_FLAG_ADMIN;
    }
    if silo.linux_abi {
        flags |= SILO_FLAG_LINUX_ABI;
    }
    if silo.graphics.enabled {
        flags |= SILO_FLAG_GRAPHICS;
        if silo.graphics.mode == "webrtc-native" {
            flags |= SILO_FLAG_WEBRTC_NATIVE;
        }
        if silo.graphics.read_only {
            flags |= SILO_FLAG_GRAPHICS_READ_ONLY;
        }
        if silo.graphics.turn_policy == "force" {
            flags |= SILO_FLAG_WEBRTC_TURN_FORCE;
        }
    }

    let mut config = SiloConfig::zero();
    config.sid = silo.sid;
    config.mode = silo.mode.0;
    config.family = silo.family_id;
    config.flags = flags;
    config.graphics_max_sessions = if silo.graphics.enabled {
        if silo.graphics.max_sessions == 0 {
            1
        } else {
            silo.graphics.max_sessions
        }
    } else {
        0
    };
    config.graphics_session_ttl_sec = if silo.graphics.enabled {
        if silo.graphics.session_ttl_sec == 0 {
            1800
        } else {
            silo.graphics.session_ttl_sec
        }
    } else {
        0
    };
    config.dma_max_domains = silo.dma.max_domains;
    config.dma_max_bytes = silo.dma.max_bytes;
    config.dma_iova_base = silo.dma.iova_base;
    config.dma_iova_limit = silo.dma.iova_limit;
    config.dma_fault_policy = silo.dma.fault_policy.to_u8();
    config
}

/// Waits until `path` resolves through `ipc_connect`, with bounded backoff.
///
/// Probes with a closed handle immediately: connecting is the readiness signal,
/// not a handle we intend to keep. Backoff doubles from 10 ms to 250 ms and the
/// total wait is capped at ~10 s.
fn wait_for_service(path: &str) -> bool {
    let mut delay = 10u32;
    let mut waited = 0u32;
    loop {
        if let Ok(handle) = call::ipc_connect(path.as_bytes()) {
            let _ = call::handle_close(handle);
            return true;
        }
        if waited >= 10_000 {
            return false;
        }
        supervisor::sleep_ms(delay);
        waited += delay;
        delay = (delay * 2).min(250);
    }
}

/// Runtime binding of one planned silo, preserved after boot.
pub(crate) struct SiloRuntime {
    pub name: String,
    pub sid: u32,
    pub handle: usize,
    pub desired: PlannedSilo,
}

/// Implements boot silos.
fn boot_silos(
    plan: BootPlan,
    supervised: &mut Vec<supervisor::SupervisedChild>,
    runtimes: &mut Vec<SiloRuntime>,
) {
    for s_def in plan.silos {
        boot_silo(s_def, supervised, runtimes);
    }
}

/// Converts declared grants into wire descriptors.
///
/// Path grants need their bytes to stay alive until the syscall returns, so the
/// caller keeps the returned buffer vector in scope.
fn grant_descriptors(grants: &[init_config::Grant]) -> (Vec<SiloGrantDesc>, Vec<Vec<u8>>) {
    let mut descs = Vec::with_capacity(grants.len());
    let mut buffers: Vec<Vec<u8>> = Vec::new();
    for grant in grants {
        let desc = match &grant.kind {
            init_config::GrantKind::Path { service, write } => {
                let bytes = service.as_str().as_bytes().to_vec();
                let desc = SiloGrantDesc {
                    kind: SILO_GRANT_PATH,
                    access: if *write { SILO_GRANT_ACCESS_WRITE } else { 0 },
                    id: bytes.as_ptr() as u64,
                    len: bytes.len() as u64,
                    _reserved: 0,
                };
                buffers.push(bytes);
                desc
            }
            init_config::GrantKind::Irq(line) => SiloGrantDesc {
                kind: SILO_GRANT_IRQ,
                access: 0,
                id: *line as u64,
                len: 0,
                _reserved: 0,
            },
            init_config::GrantKind::Pci(addr) => SiloGrantDesc {
                kind: SILO_GRANT_PCI,
                access: 0,
                id: ((addr.bus as u64) << 16)
                    | ((addr.device as u64) << 8)
                    | (addr.function as u64),
                len: 0,
                _reserved: 0,
            },
            init_config::GrantKind::Dma(bytes) => SiloGrantDesc {
                kind: SILO_GRANT_DMA,
                access: 0,
                id: *bytes,
                len: 0,
                _reserved: 0,
            },
        };
        descs.push(desc);
    }
    (descs, buffers)
}

/// Applies `grants` to an editable silo.
///
/// The path buffers stay alive until `silo_grant` returns. Returns the kernel
/// error name on failure so the caller can decide whether to keep the silo.
fn apply_grants(silo_handle: usize, grants: &[init_config::Grant]) -> Result<(), &'static str> {
    if grants.is_empty() {
        return Ok(());
    }
    let (descs, _buffers) = grant_descriptors(grants);
    // The syscall returns 0 on success; report the descriptor count.
    call::silo_grant(silo_handle, &descs).map_err(|e| e.name())?;
    log("[init] GRANTS: applied ");
    log_u32(descs.len() as u32);
    log("\n");
    if grants
        .iter()
        .any(|g| matches!(g.kind, init_config::GrantKind::Irq(_)))
    {
        log(
            "[init] NOTE: irq grants are stored by the kernel but no subsystem consumes them yet\n",
        );
    }
    Ok(())
}

/// Starts every strate of `s_def` inside `silo_handle`.
///
/// Returns the number of strates that became active and registers each
/// launched module with the supervisor. Shared by boot and in-place reload.
fn start_strates(
    silo_handle: usize,
    s_def: &PlannedSilo,
    supervised: &mut Vec<supervisor::SupervisedChild>,
) -> u32 {
    let mut active_strates = 0u32;

    if s_def.strates.is_empty() {
        log("[init] No strates declared for silo ");
        log(&s_def.name);
        log("\n");
    }

    for str_def in &s_def.strates {
        match &str_def.kind {
            PlannedKind::Elf | PlannedKind::WasmRuntime => {
                log("[init]   -> Strate: ");
                log(&str_def.name);
                log("\n");
                if let Some(launched) = launcher::launch_module(
                    silo_handle,
                    &str_def.name,
                    &str_def.binary,
                    str_def.sha256,
                ) {
                    supervisor::register(
                        supervised,
                        &str_def.name,
                        launched.pid,
                        silo_handle,
                        launched.module_handle,
                        &s_def.name,
                        s_def.admin,
                        str_def.restart,
                        str_def.critical,
                        str_def.max_restarts,
                    );
                    active_strates += 1;
                }
            }
            PlannedKind::WasmApp { service_label } => {
                log("[init]   -> Wasm-App: ");
                log(&str_def.name);
                log("\n");
                // `init-config` already resolved the runtime service label.
                let service_path = alloc::format!("/srv/strate-wasm/{}", service_label);
                match launcher::run_wasm_app(&service_path, &str_def.binary) {
                    Ok(()) => {
                        log("[init]     wasm app started: ");
                        log(&str_def.binary);
                        log("\n");
                        active_strates += 1;
                    }
                    Err(code) => {
                        log("[init]     wasm app failed: status=0x");
                        log_u32(code);
                        log(" (service=");
                        log(&service_path);
                        log(", path=");
                        log(&str_def.binary);
                        log(")\n");
                    }
                }
            }
        }
    }

    active_strates
}

/// Loads `config.json` from an OCI bundle and rewrites `s_def` so the
/// regular silo launcher starts the bundle entrypoint with the Linux ABI.
///
/// The compiled plan comes from the pure `oci-bundle` crate; this function
/// only performs the VFS read. Returns false (and logs) when the bundle is
/// unreadable or its config is invalid.
/// Applies OCI `linux.resources` limits onto the silo cgroup/controller config.
fn apply_oci_resources(config: &mut SiloConfig, plan: &oci_bundle::SiloSpec) {
    let r = &plan.resources;
    if r.mem_min != 0 {
        config.mem_min = r.mem_min;
    }
    if r.mem_max != 0 {
        config.mem_max = r.mem_max;
    }
    if r.cpu_shares != 0 {
        config.cpu_shares = r.cpu_shares;
    }
    if r.cpu_quota_us != 0 {
        config.cpu_quota_us = r.cpu_quota_us;
    }
    if r.cpu_period_us != 0 {
        config.cpu_period_us = r.cpu_period_us;
    }
    if r.max_tasks != 0 {
        config.max_tasks = r.max_tasks;
    }
}

fn seccomp_action_code(action: &str) -> u32 {
    match action {
        "SCMP_ACT_ALLOW" => SiloSeccompRule::ACTION_ALLOW,
        "SCMP_ACT_ERRNO" => SiloSeccompRule::ACTION_ERRNO,
        "SCMP_ACT_KILL" | "SCMP_ACT_KILL_PROCESS" | "SCMP_ACT_TRAP" => SiloSeccompRule::ACTION_KILL,
        _ => SiloSeccompRule::ACTION_ALLOW,
    }
}

/// Builds numeric seccomp descriptors from an OCI seccomp profile.
fn build_seccomp_launch(plan: &oci_bundle::SiloSpec) -> (u64, Vec<SiloSeccompRule>) {
    let Some(profile) = &plan.seccomp else {
        return (0, Vec::new());
    };
    let default = seccomp_action_code(&profile.default_action) as u64;
    let mut rules = Vec::new();
    for rule in &profile.rules {
        let action = seccomp_action_code(&rule.action);
        for name in &rule.names {
            if let Some(nr) = strat9_abi::linux::syscall_number_by_name(name) {
                if nr <= u32::MAX as u64 {
                    rules.push(SiloSeccompRule {
                        nr: nr as u32,
                        action,
                    });
                }
            }
        }
    }
    (default, rules)
}

/// Maps OCI `linux.namespaces` names to `SiloLaunch::namespace_flags`.
fn namespace_flags_for_names(names: &[String]) -> u64 {
    names.iter().fold(0, |flags, name| {
        flags | SiloLaunch::namespace_flag_for_oci(name).unwrap_or(0)
    })
}

fn apply_oci_bundle(s_def: &mut PlannedSilo, launch: &mut Option<oci_bundle::SiloSpec>) -> bool {
    let Some(bundle) = s_def.oci_bundle.clone() else {
        return true;
    };
    let dir = if bundle == "/" {
        "/"
    } else {
        bundle.trim_end_matches('/')
    };
    let config_path = if dir == "/" {
        String::from("/config.json")
    } else {
        alloc::format!("{}/config.json", dir)
    };
    let bytes = match read_file(&config_path) {
        Ok(bytes) => bytes,
        Err(err) => {
            log("[init] OCI bundle config read failed: ");
            log(err);
            log("\n");
            return false;
        }
    };
    match oci_bundle::parse_and_compile(&bytes, &s_def.name, dir) {
        Ok(plan) => {
            log("[init] OCI bundle: ");
            log(&plan.entrypoint);
            log("\n");
            s_def.linux_abi = true;
            s_def.strates.clear();
            s_def.strates.push(PlannedStrate {
                name: String::from("oci-container"),
                binary: plan.entrypoint.clone(),
                kind: PlannedKind::Elf,
                restart: s_def.restart,
                critical: false,
                max_restarts: s_def.max_restarts,
                provides: Vec::new(),
                requires: Vec::new(),
                sha256: None,
                grants: Vec::new(),
            });
            *launch = Some(plan);
            true
        }
        Err(err) => {
            log("[init] OCI bundle invalid: ");
            log(&alloc::format!("{}\n", err));
            false
        }
    }
}

/// Converts OCI user-namespace id mappings into wire descriptors.
fn build_id_map_descs(plan: &oci_bundle::SiloSpec) -> (Vec<SiloIdMap>, Vec<SiloIdMap>) {
    let uid = plan
        .uid_mappings
        .iter()
        .map(|m| SiloIdMap {
            container_id: m.container_id,
            host_id: m.host_id,
            size: m.size,
            _reserved: 0,
        })
        .collect();
    let gid = plan
        .gid_mappings
        .iter()
        .map(|m| SiloIdMap {
            container_id: m.container_id,
            host_id: m.host_id,
            size: m.size,
            _reserved: 0,
        })
        .collect();
    (uid, gid)
}

/// Parses optional time-namespace offset annotations into serialized wire
/// fields (`i64` nanoseconds as two's-complement `u64`).
fn parse_time_namespace_offsets(
    annotations: &alloc::collections::BTreeMap<String, String>,
) -> Result<(u64, u64), u32> {
    fn one(
        annotations: &alloc::collections::BTreeMap<String, String>,
        key: &str,
    ) -> Result<u64, u32> {
        match annotations.get(key) {
            None => Ok(0),
            Some(text) => text
                .trim()
                .parse::<i64>()
                .map(|value| value as u64)
                .map_err(|_| 22),
        }
    }
    Ok((
        one(annotations, "org.strat9.time.monotonic_offset_ns")?,
        one(annotations, "org.strat9.time.boottime_offset_ns")?,
    ))
}

/// Pushes the compiled OCI argv/env/cwd into the kernel silo record.
///
/// Buffers stay alive until `SYS_SILO_SET_LAUNCH` returns; the kernel copies
/// them before the call completes.
fn apply_launch(handle: usize, plan: &oci_bundle::SiloSpec) -> Result<(), u32> {
    let mut argv_buf: Vec<u8> = Vec::new();
    for arg in &plan.argv {
        argv_buf.extend_from_slice(arg.as_bytes());
        argv_buf.push(0);
    }
    let mut env_buf: Vec<u8> = Vec::new();
    for env in &plan.env {
        env_buf.extend_from_slice(env.as_bytes());
        env_buf.push(0);
    }
    let mut cwd_buf: Vec<u8> = Vec::new();
    cwd_buf.extend_from_slice(plan.cwd.as_bytes());
    cwd_buf.push(0);
    let mut root_buf: Vec<u8> = Vec::new();
    root_buf.extend_from_slice(plan.rootfs.as_bytes());
    root_buf.push(0);
    let mut host_buf: Vec<u8> = Vec::new();
    host_buf.extend_from_slice(plan.hostname.as_bytes());
    host_buf.push(0);
    let mut domain_buf: Vec<u8> = Vec::new();
    domain_buf.extend_from_slice(plan.domainname.as_bytes());
    domain_buf.push(0);
    let mut mount_descs: Vec<SiloMountDesc> = Vec::new();
    let mut mount_bufs: Vec<Vec<u8>> = Vec::new();
    for mount in &plan.mounts {
        if !mount.destination.starts_with('/') {
            continue;
        }
        let mut flags = if mount.read_only {
            SiloMountDesc::FLAG_READ_ONLY
        } else {
            0
        };
        let source: Option<&str> = if mount.typ.as_deref() == Some("tmpfs") {
            flags |= SiloMountDesc::FLAG_TMPFS;
            None
        } else {
            match mount.source.as_deref() {
                Some(src) if src.starts_with('/') => Some(src),
                _ if mount.typ.as_deref() == Some("proc") => Some("/proc"),
                _ if mount.typ.as_deref() == Some("sysfs") => Some("/sys"),
                _ => continue,
            }
        };
        let mut dest_buf = mount.destination.as_bytes().to_vec();
        dest_buf.push(0);
        let dest_ptr = dest_buf.as_ptr() as u64;
        let dest_len = dest_buf.len() as u64;
        mount_bufs.push(dest_buf);
        let (src_ptr, src_len) = if let Some(source) = source {
            let mut src_buf = source.as_bytes().to_vec();
            src_buf.push(0);
            let src_ptr = src_buf.as_ptr() as u64;
            let src_len = src_buf.len() as u64;
            mount_bufs.push(src_buf);
            (src_ptr, src_len)
        } else {
            (0, 0)
        };
        mount_descs.push(SiloMountDesc {
            dest_ptr,
            dest_len,
            src_ptr,
            src_len,
            flags,
        });
    }
    let (seccomp_default, seccomp_rules) = build_seccomp_launch(plan);
    let (time_monotonic_offset_ns, time_boottime_offset_ns) =
        parse_time_namespace_offsets(&plan.annotations)?;
    let (uid_map_descs, gid_map_descs) = build_id_map_descs(plan);
    let mut cgroups_buf: Vec<u8> = Vec::new();
    if let Some(path) = &plan.cgroups_path {
        cgroups_buf.extend_from_slice(path.as_bytes());
        cgroups_buf.push(0);
    }
    let mut namespace_flags = namespace_flags_for_names(&plan.namespaces);
    if !uid_map_descs.is_empty() || !gid_map_descs.is_empty() {
        namespace_flags |= SiloLaunch::NS_FLAG_USER;
    }
    let launch = SiloLaunch {
        argv_ptr: argv_buf.as_ptr() as u64,
        argv_len: argv_buf.len() as u64,
        env_ptr: env_buf.as_ptr() as u64,
        env_len: env_buf.len() as u64,
        cwd_ptr: cwd_buf.as_ptr() as u64,
        cwd_len: cwd_buf.len() as u64,
        root_ptr: root_buf.as_ptr() as u64,
        root_len: root_buf.len() as u64,
        hostname_ptr: host_buf.as_ptr() as u64,
        hostname_len: host_buf.len() as u64,
        domainname_ptr: domain_buf.as_ptr() as u64,
        domainname_len: domain_buf.len() as u64,
        uid: plan.uid as u64,
        gid: plan.gid as u64,
        mounts_ptr: mount_descs.as_ptr() as u64,
        mounts_count: mount_descs.len() as u64,
        root_flags: if plan.readonly_rootfs { 1 } else { 0 },
        namespace_flags,
        seccomp_default,
        seccomp_rules_ptr: if seccomp_rules.is_empty() {
            0
        } else {
            seccomp_rules.as_ptr() as u64
        },
        seccomp_rules_count: seccomp_rules.len() as u64,
        time_monotonic_offset_ns,
        time_boottime_offset_ns,
        uid_map_ptr: if uid_map_descs.is_empty() {
            0
        } else {
            uid_map_descs.as_ptr() as u64
        },
        uid_map_count: uid_map_descs.len() as u64,
        gid_map_ptr: if gid_map_descs.is_empty() {
            0
        } else {
            gid_map_descs.as_ptr() as u64
        },
        gid_map_count: gid_map_descs.len() as u64,
        cgroups_path_ptr: if cgroups_buf.is_empty() {
            0
        } else {
            cgroups_buf.as_ptr() as u64
        },
        cgroups_path_len: cgroups_buf.len() as u64,
    };
    call::silo_set_launch(handle, &launch)
        .map(|_| ())
        .map_err(|e| e.to_errno() as u32)
}

/// Creates and starts every strate of one planned silo.
///
/// A silo whose `requires` service is not reachable within the readiness budget
/// is skipped: `init-config` already dropped its dependents from the plan.
/// Returns the silo handle when at least one strate became active, and records
/// the binding in `runtimes` so a later `reload` can reconfigure it in place.
pub(crate) fn boot_silo(
    mut s_def: PlannedSilo,
    supervised: &mut Vec<supervisor::SupervisedChild>,
    runtimes: &mut Vec<SiloRuntime>,
) -> Option<usize> {
    let mut launch = None;
    if !apply_oci_bundle(&mut s_def, &mut launch) {
        return None;
    }
    for path in &s_def.requires {
        if !wait_for_service(path.as_str()) {
            log("[init] DEGRADED: silo ");
            log(&s_def.name);
            log(" missing required service ");
            log(path.as_str());
            log(", skipping\n");
            return None;
        }
    }

    log("[init] Creating Silo: ");
    log(&s_def.name);
    log(" (SID=");
    log_u32(s_def.sid);
    log(")\n");

    let mut config = build_silo_config(&s_def);
    if let Some(plan) = &launch {
        apply_oci_resources(&mut config, plan);
    }

    let silo_handle = match call::silo_create((&config as *const SiloConfig) as usize) {
        Ok(h) => h,
        Err(e) => {
            log("[init] silo_create failed: ");
            log(e.name());
            log("\n");
            return None;
        }
    };

    if let Some(plan) = &launch {
        if let Err(code) = apply_launch(silo_handle, plan) {
            log("[init] silo_set_launch failed: ");
            log_u32(code);
            log("\n");
            let _ = call::silo_destroy(silo_handle);
            let _ = call::handle_close(silo_handle);
            return None;
        }
    }

    // Apply declared grants before any strate is attached or started. With the
    // kernel's deny-by-default-when-declared rule, a silo whose grants failed to
    // apply must not run: it would silently run unrestricted.
    if let Err(e) = apply_grants(silo_handle, &s_def.grants) {
        log("[init] silo_grant failed: ");
        log(&s_def.name);
        log(" ");
        log(e);
        log("\n");
        if let Err(e) = call::silo_destroy(silo_handle) {
            log("[init] silo_destroy failed: ");
            log(e.name());
            log(", stopping it instead\n");
            let _ = call::silo_stop(silo_handle);
        }
        let _ = call::handle_close(silo_handle);
        return None;
    }

    if let Some(ref lbl) = s_def.label {
        if let Err(e) = call::silo_rename(silo_handle, lbl.as_ptr() as usize, lbl.len()) {
            log("[init] silo_rename failed: ");
            log(e.name());
            log("\n");
        }
    }

    let active_strates = start_strates(silo_handle, &s_def, supervised);

    // A silo whose strates all failed must not stay open: a task-less
    // `Ready` silo (and the module it still references) would be kept for
    // the rest of the boot. Destroy it, then release our handle.
    if active_strates == 0 {
        log("[init] No active strate in silo ");
        log(&s_def.name);
        log(", destroying it\n");
        if let Err(e) = call::silo_destroy(silo_handle) {
            log("[init] silo_destroy failed: ");
            log(e.name());
            log(", stopping it instead\n");
            let _ = call::silo_stop(silo_handle);
        }
        let _ = call::handle_close(silo_handle);
        return None;
    }

    runtimes.push(SiloRuntime {
        name: s_def.name.clone(),
        sid: s_def.sid,
        handle: silo_handle,
        desired: s_def,
    });
    Some(silo_handle)
}

/// Reconfigures an existing (stopped) silo in place and restarts its strates.
///
/// `s_def` must carry the live SID (the reload path forces it). Config and the
/// grant set are replaced on the same handle; no silo is created or destroyed.
/// Returns the number of strates that became active.
pub(crate) fn reconfigure_silo(
    handle: usize,
    s_def: &PlannedSilo,
    supervised: &mut Vec<supervisor::SupervisedChild>,
) -> Result<u32, &'static str> {
    let mut s_def = s_def.clone();
    let mut launch = None;
    if !apply_oci_bundle(&mut s_def, &mut launch) {
        return Err("oci bundle failed");
    }
    let s_def = &s_def;
    let mut config = build_silo_config(s_def);
    if let Some(plan) = &launch {
        apply_oci_resources(&mut config, plan);
    }
    call::silo_config(handle, (&config as *const SiloConfig) as usize).map_err(|e| e.name())?;
    if let Some(plan) = &launch {
        apply_launch(handle, plan).map_err(|_| "silo_set_launch failed")?;
    }
    call::silo_grant_reset(handle).map_err(|e| e.name())?;
    apply_grants(handle, &s_def.grants)?;

    if let Some(ref lbl) = s_def.label {
        if let Err(e) = call::silo_rename(handle, lbl.as_ptr() as usize, lbl.len()) {
            log("[init] silo_rename failed: ");
            log(e.name());
            log("\n");
        }
    }

    Ok(start_strates(handle, s_def, supervised))
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
/// Implements start.
pub unsafe extern "C" fn _start() -> ! {
    log("[init] Strat9 hierarchical boot starting\n");
    log("[init] Stage: load primary silos\n");
    let (mut silos, mut diagnostics, mut policy) = load_primary_silos();
    log("[init] Stage: apply init.target\n");
    apply_init_target(&mut policy);
    log("[init] Stage: apply kernel cmdline\n");
    apply_kernel_cmdline(&mut policy);
    log("[init] Stage: merge wasm overlay\n");
    diagnostics.extend(merge_wasm_test_overlay(&mut silos));
    log("[init] Stage: ensure required silos\n");
    let plan = build_plan_with_policy(silos, diagnostics, policy);
    for diagnostic in &plan.diagnostics {
        log_diagnostic(diagnostic);
    }
    for silo in &plan.silos {
        if !silo.grants.is_empty() {
            log("[init] GRANTS: ");
            log(&silo.name);
            log(" declares ");
            log_u32(silo.grants.len() as u32);
            log(" grant(s)\n");
        }
    }
    log("[init] Stage: boot silos\n");
    let mut supervised = Vec::with_capacity(supervisor::CAPACITY);
    // The plan is already in dependency order: the supervisor reuses it to stop
    // children in reverse order on shutdown.
    let plan_order: Vec<alloc::string::String> =
        plan.silos.iter().map(|s| s.name.clone()).collect();
    let mut runtimes = Vec::new();
    boot_silos(plan, &mut supervised, &mut runtimes);
    log("[init] Boot complete.\n");
    let control_port = control::init_port();
    supervisor::run(supervised, control_port, plan_order, runtimes);
}

#[cfg(not(test))]
#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    call::handle_panic("init", info)
}

#[cfg(test)]
mod tests {
    use super::*;
    use init_config::{Dma, Grant, GrantKind, Graphics, Mode, RestartPolicy};

    fn planned_silo() -> PlannedSilo {
        PlannedSilo {
            name: String::from("svc"),
            label: None,
            sid: 100,
            family_id: 0,
            mode: Mode(0o700),
            admin: true,
            linux_abi: false,
            oci_bundle: None,
            graphics: Graphics::default(),
            dma: Dma::default(),
            restart: RestartPolicy::Always,
            critical: false,
            max_restarts: 3,
            strates: Vec::new(),
            provides: Vec::new(),
            requires: Vec::new(),
            sha256: None,
            grants: Vec::new(),
        }
    }

    #[test]
    fn cmdline_target_requires_a_known_profile() {
        assert!(cmdline_sets_target("quiet init.target=minimal"));
        assert!(cmdline_sets_target("init.target=full\0root=/dev/vda"));
        assert!(!cmdline_sets_target("quiet"));
        assert!(!cmdline_sets_target("init.target=nope"));
        assert!(!cmdline_sets_target("init.target="));
    }

    #[test]
    fn silo_config_maps_graphics_defaults_and_flags() {
        let mut silo = planned_silo();
        let cfg = build_silo_config(&silo);
        assert_eq!(cfg.flags, SILO_FLAG_ADMIN);
        silo.linux_abi = true;
        assert_eq!(
            build_silo_config(&silo).flags,
            SILO_FLAG_ADMIN | SILO_FLAG_LINUX_ABI
        );
        silo.linux_abi = false;
        assert_eq!(cfg.graphics_max_sessions, 0);
        assert_eq!(cfg.graphics_session_ttl_sec, 0);
        assert_eq!(cfg.mode, 0o700);
        assert_eq!(cfg.family, 0);

        silo.graphics = Graphics {
            enabled: true,
            mode: String::from("webrtc-native"),
            read_only: true,
            max_sessions: 0,
            session_ttl_sec: 0,
            turn_policy: String::from("force"),
        };
        let cfg = build_silo_config(&silo);
        assert_eq!(
            cfg.flags,
            SILO_FLAG_ADMIN
                | SILO_FLAG_GRAPHICS
                | SILO_FLAG_WEBRTC_NATIVE
                | SILO_FLAG_GRAPHICS_READ_ONLY
                | SILO_FLAG_WEBRTC_TURN_FORCE
        );
        assert_eq!(cfg.graphics_max_sessions, 1);
        assert_eq!(cfg.graphics_session_ttl_sec, 1800);

        silo.graphics.max_sessions = 8;
        silo.graphics.session_ttl_sec = 60;
        silo.graphics.read_only = false;
        silo.graphics.turn_policy = String::from("auto");
        let cfg = build_silo_config(&silo);
        assert_eq!(cfg.graphics_max_sessions, 8);
        assert_eq!(cfg.graphics_session_ttl_sec, 60);
        assert_eq!(
            cfg.flags,
            SILO_FLAG_ADMIN | SILO_FLAG_GRAPHICS | SILO_FLAG_WEBRTC_NATIVE
        );
    }

    #[test]
    fn grant_descriptors_keep_path_buffers_alive_and_encode_fields() {
        let grants = vec![
            Grant::parse("/cfg:rw").unwrap(),
            Grant::parse("irq:5").unwrap(),
            Grant::parse("pci:00:1f.2").unwrap(),
            Grant::parse("dma:16M").unwrap(),
        ];
        assert!(matches!(
            grants[0].kind,
            GrantKind::Path { write: true, .. }
        ));
        let (descs, buffers) = grant_descriptors(&grants);
        assert_eq!(descs.len(), 4);
        assert_eq!(buffers.len(), 1);
        assert_eq!(buffers[0], b"/cfg");
        assert_eq!(descs[0].kind, SILO_GRANT_PATH);
        assert_eq!(descs[0].access, SILO_GRANT_ACCESS_WRITE);
        assert_eq!(descs[0].id, buffers[0].as_ptr() as u64);
        assert_eq!(descs[0].len, 4);
        assert_eq!(descs[1].kind, SILO_GRANT_IRQ);
        assert_eq!(descs[1].id, 5);
        assert_eq!(descs[2].kind, SILO_GRANT_PCI);
        assert_eq!(descs[2].id, (0u64 << 16) | (0x1f << 8) | 2);
        assert_eq!(descs[3].kind, SILO_GRANT_DMA);
        assert_eq!(descs[3].id, 16 * 1024 * 1024);
    }
    #[test]
    fn applies_oci_resources_to_silo_config() {
        let mut config = SiloConfig::zero();
        let mut plan = oci_bundle::parse_and_compile(
            br#"{
                "root": {"path": "rootfs"},
                "process": {"args": ["/x"]},
                "linux": {"resources": {
                    "memory": {"limit": 67108864, "reservation": 8388608},
                    "cpu": {"shares": 512, "quota": 50000, "period": 100000},
                    "pids": {"limit": 32}
                }}
            }"#,
            "cg",
            "/b",
        )
        .unwrap();
        apply_oci_resources(&mut config, &plan);
        assert_eq!(config.mem_min, 8_388_608);
        assert_eq!(config.mem_max, 67_108_864);
        assert_eq!(config.cpu_shares, 512);
        assert_eq!(config.cpu_quota_us, 50_000);
        assert_eq!(config.cpu_period_us, 100_000);
        assert_eq!(config.max_tasks, 32);
    }

    #[test]
    fn builds_seccomp_rules_from_oci_profile() {
        let plan = oci_bundle::parse_and_compile(
            br#"{
                "root": {"path": "rootfs"},
                "process": {"args": ["/x"]},
                "linux": {
                    "seccomp": {
                        "defaultAction": "SCMP_ACT_ERRNO",
                        "architectures": ["SCMP_ARCH_X86_64"],
                        "syscalls": [
                            {"names": ["read", "write", "exit_group"], "action": "SCMP_ACT_ALLOW"},
                            {"names": ["getpid"], "action": "SCMP_ACT_ERRNO"}
                        ]
                    }
                }
            }"#,
            "sc",
            "/b",
        )
        .unwrap();
        let (default, rules) = build_seccomp_launch(&plan);
        assert_eq!(default, SiloSeccompRule::ACTION_ERRNO as u64);
        assert_eq!(rules.len(), 4);
        assert!(rules.iter().any(|r| r.nr == 0 && r.action == 0));
        assert!(rules.iter().any(|r| r.nr == 1 && r.action == 0));
        assert!(rules.iter().any(|r| r.nr == 231 && r.action == 0));
        assert!(rules.iter().any(|r| r.nr == 39 && r.action == 1));
        let minimal = oci_bundle::parse_and_compile(
            br#"{"root": {"path": "rootfs"}, "process": {"args": ["/x"]}}"#,
            "no-sc",
            "/b",
        )
        .unwrap();
        assert_eq!(build_seccomp_launch(&minimal), (0, Vec::new()));
    }

    #[test]
    fn maps_all_oci_namespace_names_to_flags() {
        let names: Vec<String> = [
            "pid", "uts", "mount", "ipc", "network", "user", "cgroup", "time",
        ]
        .iter()
        .map(|s| String::from(*s))
        .collect();
        assert_eq!(namespace_flags_for_names(&names), SiloLaunch::NS_FLAG_ALL);
        assert_eq!(
            namespace_flags_for_names(&[String::from("network"), String::from("ipc")]),
            SiloLaunch::NS_FLAG_NET | SiloLaunch::NS_FLAG_IPC
        );
        assert_eq!(namespace_flags_for_names(&[String::from("bogus")]), 0);
    }

    #[test]
    fn parses_time_namespace_annotation_offsets() {
        let mut map = alloc::collections::BTreeMap::new();
        assert_eq!(parse_time_namespace_offsets(&map), Ok((0, 0)));
        map.insert(
            String::from("org.strat9.time.monotonic_offset_ns"),
            String::from("1000000000"),
        );
        map.insert(
            String::from("org.strat9.time.boottime_offset_ns"),
            String::from("-5"),
        );
        assert_eq!(
            parse_time_namespace_offsets(&map),
            Ok((1_000_000_000, (-5i64) as u64))
        );
        map.insert(
            String::from("org.strat9.time.monotonic_offset_ns"),
            String::from("not-a-number"),
        );
        assert!(parse_time_namespace_offsets(&map).is_err());
    }

    #[test]
    fn maps_user_namespace_descriptors_from_oci_plan() {
        let plan = oci_bundle::parse_and_compile(
            br#"{
                "root": {"path": "rootfs"},
                "process": {"args": ["/x"]},
                "linux": {
                    "namespaces": [{"type": "user"}],
                    "uidMappings": [
                        {"containerID": 0, "hostID": 1000, "size": 1}
                    ],
                    "gidMappings": [
                        {"containerID": 0, "hostID": 2000, "size": 2}
                    ]
                }
            }"#,
            "userns",
            "/b",
        )
        .unwrap();
        let (uid, gid) = build_id_map_descs(&plan);
        assert_eq!(uid.len(), 1);
        assert_eq!(uid[0].container_id, 0);
        assert_eq!(uid[0].host_id, 1000);
        assert_eq!(uid[0].size, 1);
        assert_eq!(gid.len(), 1);
        assert_eq!(gid[0].host_id, 2000);
        assert_eq!(gid[0].size, 2);
    }
}
