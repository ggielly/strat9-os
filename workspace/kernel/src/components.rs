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

//! Kernel component declarations : Strat9-OS boot orchestration.
//!
//! Each function annotated with `#[component::init_component]` is registered
//! in the `.component_entries` linker section.  `component::init_all()` reads
//! that section at runtime, topologically sorts the entries according to their
//! `depends_on` edges (with `priority` as a tiebreaker), and calls them in order.
//!
//! ## Stages
//!
//! | Stage       | When                                    |
//! |-------------|-----------------------------------------|
//! | `bootstrap` | Before SMP, early kernel init           |
//! | `kthread`   | After SMP, in kernel-thread context     |
//! | `hardware`  | After scheduler, device/driver probing  |
//! | `process`   | After first user process is created     |
//!
//! ## Syntax
//!
//! ```rust,no_run
//! #[component::init_component(bootstrap, priority = 1)]
//! fn vfs_init() -> Result<(), ComponentInitError> { … }
//!
//! #[component::init_component(kthread, priority = 2, depends_on = vfs_init)]
//! fn fs_ext4_init() -> Result<(), ComponentInitError> { … }
//!
//! #[component::init_component(hardware, priority = 1)]
//! fn drivers_init() -> Result<(), ComponentInitError> { … }
//!
//! #[component::init_component(kthread, priority = 3, depends_on = [vfs_init, ipc_init])]
//! fn silo_init() -> Result<(), ComponentInitError> { … }
//! ```

use component::ComponentInitError;

// ============================================================================
// Bootstrap stage : early kernel init (before SMP)
//
// Components that depend on local kernel_main state (e.g. mmap_work for
// memory_init) remain as markers : the real init happens inline in kernel_main
// before `init_all(Bootstrap)` is called.  Components that are self-contained
// do their real work here.
// ============================================================================

/// Memory management : marker : real init is inline in kernel_main (Phase 2)
/// because it requires the working memory map which is a local variable.
#[component::init_component(bootstrap, priority = 0)]
fn memory_init() -> Result<(), ComponentInitError> {
    log::info!("[component] Memory management initialized");
    Ok(())
}

/// Logger : marker : already initialized before the component system runs.
#[component::init_component(bootstrap, priority = 1, depends_on = memory_init)]
fn logger_init() -> Result<(), ComponentInitError> {
    log::info!("[component] Logger initialized");
    Ok(())
}

/// Architecture primitives (TSS, GDT, SYSCALL) : needs memory for TSS allocation.
/// Marker : real init is inline in kernel_main because it must run before
/// the component system is invoked (bootstrap components depend on GDT/TSS).
#[component::init_component(bootstrap, priority = 1, depends_on = memory_init)]
fn arch_init() -> Result<(), ComponentInitError> {
    log::info!("[component] Architecture primitives initialized (marker)");
    Ok(())
}

/// Synchronization primitives : foundational, no deps beyond memory.
#[component::init_component(bootstrap, priority = 2, depends_on = memory_init)]
fn sync_init() -> Result<(), ComponentInitError> {
    log::info!("[component] Sync primitives initialized");
    Ok(())
}

/// ACPI and power management.
#[component::init_component(bootstrap, priority = 3, depends_on = [memory_init, arch_init])]
fn acpi_init() -> Result<(), ComponentInitError> {
    log::info!("[component] ACPI initialized");
    Ok(())
}

/// Capability-based security : needs memory; used by VFS and IPC.
#[component::init_component(bootstrap, priority = 3, depends_on = memory_init)]
fn capability_init() -> Result<(), ComponentInitError> {
    // Capability system is initialized on first use (spin::Once).
    // This marker ensures the component graph reflects the dependency.
    log::info!("[component] Capability system initialized");
    Ok(())
}

/// Virtual file system : needs memory and capability subsystem.
/// Marker : real init is inline in kernel_main because it requires
/// `register_boot_modules()` with boot args that aren't available here.
#[component::init_component(bootstrap, priority = 4, depends_on = [memory_init, capability_init])]
fn vfs_init() -> Result<(), ComponentInitError> {
    log::info!("[component] VFS initialized (marker)");
    Ok(())
}

/// IPC : inter-process communication primitives.
#[component::init_component(bootstrap, priority = 4, depends_on = [memory_init, capability_init])]
fn ipc_init() -> Result<(), ComponentInitError> {
    log::info!("[component] IPC initialized");
    Ok(())
}

/// Driver framework : needs arch primitives and memory.
#[component::init_component(bootstrap, priority = 5, depends_on = [memory_init, arch_init])]
fn drivers_init() -> Result<(), ComponentInitError> {
    log::info!("[component] Driver framework initialized");
    Ok(())
}

/// Bare-metal virtualization s9vm: capability detection then hardware
/// activation on the boot CPU. The `bootstrap` stage runs after the frame
/// allocator and paging, so the activation region can be allocated. Missing
/// VT-x is never fatal.
#[cfg(target_arch = "x86_64")]
#[component::init_component(bootstrap, priority = 6, depends_on = [memory_init, arch_init, sync_init])]
fn s9vm_init() -> Result<(), ComponentInitError> {
    crate::s9vm::init();
    Ok(())
}

// ============================================================================
// Kthread stage : after SMP, in kernel-thread context
// ============================================================================

/// Process and task management : marker : scheduler is already running
/// (init_all(Kthread) is called after init_scheduler() in kernel_main).
#[component::init_component(kthread, priority = 0)]
fn process_init() -> Result<(), ComponentInitError> {
    log::info!("[component] Process management initialized");
    Ok(())
}

/// Namespace management : depends on VFS being ready (bootstrap stage).
/// Cross-stage dep on `vfs_init` is skipped by the topo-sort (it's in a
/// different stage) and is guaranteed by stage ordering.
#[component::init_component(kthread, priority = 1, depends_on = process_init)]
fn namespace_init() -> Result<(), ComponentInitError> {
    log::info!("[component] Namespace management initialized");
    Ok(())
}

/// Syscall interface : needs process + arch.
#[component::init_component(kthread, priority = 1, depends_on = process_init)]
fn syscall_init() -> Result<(), ComponentInitError> {
    log::info!("[component] Syscall interface initialized");
    Ok(())
}

/// Silo management : needs process + namespace + syscall.
#[component::init_component(kthread, priority = 2, depends_on = [namespace_init, syscall_init])]
fn silo_init() -> Result<(), ComponentInitError> {
    log::info!("[component] Silo management initialized");
    Ok(())
}

// ============================================================================
// Hardware stage : after scheduler, device/driver probing
// ============================================================================

/// PCI bus enumeration and early hardware probing.
#[component::init_component(hardware, priority = 0)]
fn pci_init() -> Result<(), ComponentInitError> {
    #[cfg(feature = "selftest")]
    crate::hardware::module_loader::run_selftest();
    crate::hardware::module_loader::run_pending_inits();
    crate::hardware::init();
    log::info!("[component] PCI and hardware framework initialized");
    Ok(())
}

/// Storage drivers (VirtIO block, AHCI, NVMe), via the driver registry.
#[component::init_component(hardware, priority = 3, depends_on = pci_init)]
fn storage_init() -> Result<(), ComponentInitError> {
    if !crate::debug_cfg::STORAGE_ENABLED {
        log::warn!("[component] Storage init disabled (STORAGE_ENABLED=false)");
        return Ok(());
    }
    crate::hardware::storage::init();
    crate::arch::speaker::beep_phase(10); // Storage
    log::info!("[component] Storage drivers initialized");
    Ok(())
}

/// Network drivers (VirtIO net, E1000, …), via the driver registry.
#[component::init_component(hardware, priority = 2, depends_on = pci_init)]
fn nic_init() -> Result<(), ComponentInitError> {
    crate::hardware::nic::init();
    crate::arch::speaker::beep_phase(9); // NIC
    let interfaces = crate::hardware::nic::list_interfaces().len();
    if interfaces == 0 {
        log::warn!("[component] Network drivers initialized (no interface registered)");
    } else {
        log::info!(
            "[component] Network drivers initialized ({} interface(s))",
            interfaces
        );
    }
    Ok(())
}

/// Timer subsystem (HPET, RTC, APIC timer start).
#[component::init_component(hardware, priority = 1, depends_on = pci_init)]
fn timer_init() -> Result<(), ComponentInitError> {
    crate::hardware::timer::init();
    crate::arch::speaker::beep_phase(11); // Timer
    log::info!("[component] Timer subsystem initialized");
    Ok(())
}

/// GPU / framebuffer drivers (VirtIO GPU, AMD GPU, framebuffer).
#[component::init_component(hardware, priority = 4, depends_on = pci_init)]
fn gpu_init() -> Result<(), ComponentInitError> {
    crate::hardware::gpu_init();
    crate::arch::speaker::beep_phase(15); // Framebuffer
    log::info!("[component] GPU/framebuffer drivers initialized");
    Ok(())
}

/// USB controllers (xHCI, EHCI, UHCI).
#[component::init_component(hardware, priority = 0, depends_on = pci_init)]
fn usb_init() -> Result<(), ComponentInitError> {
    crate::hardware::usb::init();
    log::info!("[component] USB controllers initialized");
    Ok(())
}

// ============================================================================
// Process stage : after the first user process has been created
// ============================================================================

/// Network stack (userspace component stub).
#[component::init_component(process, priority = 0)]
fn network_init() -> Result<(), ComponentInitError> {
    log::info!("[component] Network stack initialized");
    Ok(())
}

/// Filesystem servers (userspace components).
#[component::init_component(process, priority = 1, depends_on = network_init)]
fn filesystem_init() -> Result<(), ComponentInitError> {
    log::info!("[component] Filesystem servers initialized");
    Ok(())
}

struct ParallelWave {
    entries: alloc::vec::Vec<&'static component::ComponentEntry>,
    results: alloc::vec::Vec<Option<Result<(), ComponentInitError>>>,
    next: usize,
    done: usize,
}

static PARALLEL_WAVE: spin::Mutex<Option<ParallelWave>> = spin::Mutex::new(None);
static PARALLEL_ACTIVE: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

fn claim_parallel_job() -> Option<(&'static component::ComponentEntry, usize)> {
    let mut guard = PARALLEL_WAVE.lock();
    let wave = guard.as_mut()?;
    if wave.next >= wave.entries.len() {
        return None;
    }
    let idx = wave.next;
    wave.next += 1;
    Some((wave.entries[idx], idx))
}

fn complete_parallel_job(idx: usize, result: Result<(), ComponentInitError>) {
    let mut guard = PARALLEL_WAVE.lock();
    if let Some(wave) = guard.as_mut() {
        if wave.results[idx].is_none() {
            wave.results[idx] = Some(result);
            wave.done += 1;
        }
    }
}

/// Secondary CPUs spin here while waiting for the scheduler gate: they help
/// execute independent component initializers published by the boot CPU.
pub fn ap_help_parallel_components() {
    if !PARALLEL_ACTIVE.load(core::sync::atomic::Ordering::Acquire) {
        return;
    }
    if let Some((entry, idx)) = claim_parallel_job() {
        let result = (entry.init_fn)();
        complete_parallel_job(idx, result);
    }
}

/// Execute one wave on the boot CPU plus any waiting secondary CPUs.
#[cfg(target_arch = "x86_64")]
fn run_wave_ap(
    entries: &[&'static component::ComponentEntry],
) -> alloc::vec::Vec<Result<(), ComponentInitError>> {
    let n = entries.len();
    {
        let mut guard = PARALLEL_WAVE.lock();
        *guard = Some(ParallelWave {
            entries: entries.to_vec(),
            results: (0..n).map(|_| None).collect(),
            next: 0,
            done: 0,
        });
    }
    PARALLEL_ACTIVE.store(true, core::sync::atomic::Ordering::Release);
    loop {
        let Some((entry, idx)) = claim_parallel_job() else {
            break;
        };
        let result = (entry.init_fn)();
        complete_parallel_job(idx, result);
    }
    let results = loop {
        let mut guard = PARALLEL_WAVE.lock();
        if let Some(wave) = guard.as_mut() {
            if wave.done == n {
                let results = wave
                    .results
                    .drain(..)
                    .map(|r| r.unwrap_or(Err(ComponentInitError::Unknown)))
                    .collect();
                *guard = None;
                break results;
            }
        }
        drop(guard);
        core::hint::spin_loop();
    };
    PARALLEL_ACTIVE.store(false, core::sync::atomic::Ordering::Release);
    results
}

/// Kernel parallel executor for independent component waves. During early
/// boot (before the scheduler runs) the boot CPU and waiting secondary CPUs
/// share the wave; later, when called from a task context on SMP, kthreads
/// are used instead. Falls back to inline execution when neither is possible.
pub fn run_components_parallel(
    entries: &[&'static component::ComponentEntry],
) -> alloc::vec::Vec<Result<(), ComponentInitError>> {
    use alloc::vec::Vec;
    let n = entries.len();
    if n == 0 {
        return Vec::new();
    }
    if n == 1 || crate::arch::percpu::get_cpu_count() <= 1 {
        return entries.iter().map(|e| (e.init_fn)()).collect();
    }
    #[cfg(target_arch = "x86_64")]
    {
        return run_wave_ap(entries);
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        if crate::process::kthread::current_task().is_none() {
            return entries.iter().map(|e| (e.init_fn)()).collect();
        }
        use alloc::sync::Arc;
        use core::sync::atomic::{AtomicUsize, Ordering};
        let slots: Arc<spin::Mutex<Vec<Option<Result<(), ComponentInitError>>>>> =
            Arc::new(spin::Mutex::new((0..n).map(|_| None).collect()));
        let pending = Arc::new(AtomicUsize::new(n));
        for (idx, entry) in entries.iter().enumerate() {
            let entry = *entry;
            let slots_worker = slots.clone();
            let pending_worker = pending.clone();
            let spawned = crate::process::kthread::spawn(entry.name, move || {
                let result = (entry.init_fn)();
                slots_worker.lock()[idx] = Some(result);
                pending_worker.fetch_sub(1, Ordering::AcqRel);
            });
            if spawned.is_err() {
                slots.lock()[idx] = Some((entry.init_fn)());
                pending.fetch_sub(1, Ordering::AcqRel);
            }
        }
        while pending.load(Ordering::Acquire) > 0 {
            crate::process::kthread::yield_now();
        }
        let mut slots = slots.lock();
        slots
            .drain(..)
            .map(|r| r.unwrap_or(Err(ComponentInitError::Unknown)))
            .collect()
    }
}
