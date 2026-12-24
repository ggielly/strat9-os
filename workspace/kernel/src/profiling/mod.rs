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

//! Lightweight sampling profiler.
//!
//! The timer interrupt records a fixed-size stack sample into a per-CPU ring.
//! Producers are interrupt context, so they only ever `try_lock`: a contended
//! ring drops the sample and bumps a counter instead of spinning or blocking.
//! Nothing here allocates on the recording path.
//!
//! Runtime collection is off by default; `start(interval_ticks)` enables it.

use alloc::{
    collections::BTreeMap,
    format,
    string::{String, ToString},
    vec::Vec,
};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::{arch::percpu, sync::SpinLock};

/// Maximum frames captured per sample (leaf first).
pub const MAX_FRAMES: usize = 16;
/// Samples retained per CPU.
pub const RING_CAPACITY: usize = 2048;
/// Frames above this limit are never accepted during a kernel unwind.
pub const MAX_FRAME_DEPTH: usize = MAX_FRAMES;
/// First address of the canonical higher-half kernel map (HHDM included).
const KERNEL_ADDR_START: u64 = 0xffff_8000_0000_0000;
/// Largest accepted gap between consecutive frame pointers.
const MAX_RBP_DELTA: u64 = 64 * 1024;

/// One captured sample. Fixed size, no heap references.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sample {
    pub ticks: u64,
    pub cpu: u16,
    pub pid: u32,
    pub tid: u32,
    pub rip: u64,
    pub rsp: u64,
    pub rbp: u64,
    pub cr3: u64,
    pub depth: u8,
    pub frames: [u64; MAX_FRAMES],
}

impl Sample {
    /// All-zero sample; used to initialise ring storage.
    pub const EMPTY: Self = Self {
        ticks: 0,
        cpu: 0,
        pid: 0,
        tid: 0,
        rip: 0,
        rsp: 0,
        rbp: 0,
        cr3: 0,
        depth: 0,
        frames: [0; MAX_FRAMES],
    };

    /// Captured frames, leaf first.
    #[inline]
    pub fn stack(&self) -> &[u64] {
        let depth = (self.depth as usize).min(MAX_FRAMES);
        &self.frames[..depth]
    }
}

/// Aggregate counters exposed to the shell and tests.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// Samples retained across all rings (including overwritten ones).
    pub stored: u64,
    /// Samples discarded because the producer ring was contended.
    pub dropped: u64,
}

struct CpuRing {
    head: usize,
    len: usize,
    stored: u64,
    samples: [Sample; RING_CAPACITY],
}

impl CpuRing {
    const fn new() -> Self {
        Self {
            head: 0,
            len: 0,
            stored: 0,
            samples: [Sample::EMPTY; RING_CAPACITY],
        }
    }

    fn push(&mut self, sample: Sample) {
        self.samples[self.head] = sample;
        self.head = (self.head + 1) % RING_CAPACITY;
        if self.len < RING_CAPACITY {
            self.len += 1;
        }
        self.stored = self.stored.saturating_add(1);
    }

    fn clear(&mut self) {
        self.head = 0;
        self.len = 0;
        self.stored = 0;
    }

    /// Oldest-to-newest copy of up to `limit` samples.
    fn snapshot(&self, limit: usize) -> Vec<Sample> {
        let n = self.len.min(limit);
        let mut out = Vec::with_capacity(n);
        if n == 0 {
            return out;
        }
        let start = (self.head + RING_CAPACITY - n) % RING_CAPACITY;
        for i in 0..n {
            out.push(self.samples[(start + i) % RING_CAPACITY]);
        }
        out
    }
}

static ENABLED: AtomicBool = AtomicBool::new(false);
static INTERVAL: AtomicU64 = AtomicU64::new(1);
static DROPPED: [AtomicU64; percpu::MAX_CPUS] = [const { AtomicU64::new(0) }; percpu::MAX_CPUS];
static RINGS: [SpinLock<CpuRing>; percpu::MAX_CPUS] =
    [const { SpinLock::new(CpuRing::new()) }; percpu::MAX_CPUS];

/// Start sampling every `interval_ticks` timer ticks (minimum 1).
pub fn start(interval_ticks: u64) {
    INTERVAL.store(interval_ticks.max(1), Ordering::Relaxed);
    ENABLED.store(true, Ordering::Release);
}

/// Stop sampling. Captured samples remain readable.
pub fn stop() {
    ENABLED.store(false, Ordering::Release);
}

/// Whether sampling is currently enabled.
#[inline]
pub fn enabled() -> bool {
    ENABLED.load(Ordering::Acquire)
}

/// Current sampling interval in timer ticks.
#[inline]
pub fn interval() -> u64 {
    INTERVAL.load(Ordering::Relaxed)
}

/// Reset all rings and counters.
pub fn clear() {
    for ring in RINGS.iter() {
        if let Some(mut guard) = ring.try_lock() {
            guard.clear();
        }
    }
    for dropped in DROPPED.iter() {
        dropped.store(0, Ordering::Relaxed);
    }
}

/// Sum of stored/dropped counters across CPUs.
pub fn stats() -> Stats {
    let mut out = Stats::default();
    for (cpu, ring) in RINGS.iter().enumerate() {
        if let Some(guard) = ring.try_lock() {
            out.stored = out.stored.saturating_add(guard.stored);
        }
        out.dropped = out
            .dropped
            .saturating_add(DROPPED[cpu].load(Ordering::Relaxed));
    }
    out
}

/// All captured samples, CPU index ascending, oldest first within each CPU.
pub fn snapshot() -> Vec<Sample> {
    snapshot_limit(usize::MAX)
}

/// Same as [`snapshot`] but keeps at most `per_cpu` samples per CPU.
pub fn snapshot_limit(per_cpu: usize) -> Vec<Sample> {
    let mut out = Vec::new();
    for cpu in 0..percpu::MAX_CPUS {
        out.extend(snapshot_cpu(cpu, per_cpu));
    }
    out
}

/// Captured samples for one CPU, oldest first.
pub fn snapshot_cpu(cpu: usize, limit: usize) -> Vec<Sample> {
    if cpu >= percpu::MAX_CPUS {
        return Vec::new();
    }
    let limit = limit.max(1);
    match RINGS[cpu].try_lock() {
        Some(guard) => guard.snapshot(limit),
        None => Vec::new(),
    }
}

/// Aggregate samples by their captured frame stack (leaf first).
pub fn folded() -> BTreeMap<Vec<u64>, u64> {
    let mut map: BTreeMap<Vec<u64>, u64> = BTreeMap::new();
    for sample in snapshot() {
        *map.entry(sample.stack().to_vec()).or_insert(0) += 1;
    }
    map
}

/// Folded text lines ordered by descending count, at most `max_lines`.
///
/// Format: `root;cpu=N;pid=N;tid=N;0x...;... count`.
pub fn folded_text(max_lines: usize) -> Vec<String> {
    let samples = snapshot();
    let mut counts: BTreeMap<Vec<u64>, u64> = BTreeMap::new();
    let mut meta: BTreeMap<Vec<u64>, Sample> = BTreeMap::new();
    for sample in samples {
        let key = sample.stack().to_vec();
        *counts.entry(key.clone()).or_insert(0) += 1;
        meta.entry(key).or_insert(sample);
    }

    let mut rows: Vec<(Vec<u64>, u64, Sample)> = counts
        .into_iter()
        .map(|(key, count)| {
            let sample = meta[&key];
            (key, count, sample)
        })
        .collect();
    rows.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    let mut lines = Vec::with_capacity(rows.len().min(max_lines));
    for (key, count, sample) in rows.into_iter().take(max_lines) {
        let mut line = format!(
            "root;cpu={};pid={};tid={}",
            sample.cpu, sample.pid, sample.tid
        );
        for frame in key {
            line.push_str(&format!(";0x{:x}", frame));
        }
        line.push(' ');
        line.push_str(&count.to_string());
        lines.push(line);
    }
    lines
}

/// Canonical higher-half kernel address check.
#[inline]
pub fn is_kernel_address(addr: u64) -> bool {
    #[cfg(target_arch = "riscv64")]
    {
        // Sv39: kernel text and the HHDM are identity-mapped at their
        // physical addresses; the vmalloc arena lives in the high half.
        return crate::memory::physical_access::identity_range_accessible(addr, 1)
            || addr >= 0xFFFF_FFC0_0000_0000;
    }
    #[cfg(target_arch = "x86_64")]
    {
        (addr >> 48) == 0xffff && addr >= KERNEL_ADDR_START
    }
}

/// Pure frame-pointer unwind shared by the IRQ path and host tests.
///
/// Ring-3 samples deliberately record the leaf only: following a user RBP chain
/// from kernel context would fault on arbitrary user memory. Kernel samples
/// stop at the first invalid frame pointer, return address, non-ascending RBP,
/// oversized delta, duplicate frame or the depth limit.
pub fn build_stack(
    rip: u64,
    rsp: u64,
    rbp: u64,
    from_user: bool,
    read: &mut dyn FnMut(u64) -> Option<u64>,
) -> ([u64; MAX_FRAMES], u8) {
    let mut frames = [0u64; MAX_FRAMES];
    if from_user {
        frames[0] = rip;
        return (frames, 1);
    }
    if rip == 0 || !is_kernel_address(rip) {
        return (frames, 0);
    }
    frames[0] = rip;
    let mut depth = 1usize;
    let mut cur_rbp = rbp;

    while depth < MAX_FRAME_DEPTH {
        if !is_kernel_address(cur_rbp) || cur_rbp & 7 != 0 || cur_rbp < rsp {
            break;
        }
        let next_rbp = match read(cur_rbp) {
            Some(value) => value,
            None => break,
        };
        let Some(ret_slot) = cur_rbp.checked_add(8) else {
            break;
        };
        let ret = match read(ret_slot) {
            Some(value) => value,
            None => break,
        };
        if !is_kernel_address(ret) || next_rbp <= cur_rbp {
            break;
        }
        if next_rbp - cur_rbp > MAX_RBP_DELTA || next_rbp < rsp || next_rbp & 7 != 0 {
            break;
        }
        if frames[..depth].contains(&ret) {
            break;
        }
        frames[depth] = ret;
        depth += 1;
        cur_rbp = next_rbp;
    }

    (frames, depth as u8)
}

/// Read a `u64` after validating and translating its virtual address.
///
/// The physical page is reached through the HHDM, never by dereferencing the
/// caller-supplied virtual address directly.
fn read_kernel_u64(addr: u64) -> Option<u64> {
    if !is_kernel_address(addr) {
        return None;
    }
    #[cfg(target_arch = "x86_64")]
    let phys = crate::memory::paging::translate(x86_64::VirtAddr::new(addr))?;
    #[cfg(not(target_arch = "x86_64"))]
    let phys = crate::memory::paging::translate(crate::arch::xshim::VirtAddr::new(addr))?;
    let virt = crate::memory::phys_to_virt(phys.as_u64());
    // SAFETY: `translate` returned a live physical mapping for `addr`; the HHDM
    // virtual alias is therefore valid for a u64 read. `read_unaligned` avoids
    // requiring 8-byte alignment from the interrupted stack.
    Some(unsafe { core::ptr::read_unaligned(virt as *const u64) })
}

#[inline]
fn current_cpu() -> Option<usize> {
    let cpu = percpu::current_cpu_index();
    (cpu < percpu::MAX_CPUS).then_some(cpu)
}

/// Record a pre-built sample into its CPU ring. Used by the IRQ hook and tests.
///
/// Never blocks: if another producer owns the ring the sample is dropped and
/// accounted for.
pub fn record(sample: Sample) {
    let cpu = sample.cpu as usize;
    if cpu >= percpu::MAX_CPUS {
        return;
    }
    match RINGS[cpu].try_lock() {
        Some(mut ring) => ring.push(sample),
        None => {
            DROPPED[cpu].fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Capture a sample from the timer interrupt frame.
///
/// `frame` is the saved `SyscallFrame` of the interrupted context: its IRET
/// fields hold the interrupted RIP/RSP/CS. Called before scheduler work so the
/// sample describes the workload that was running.
pub fn record_from_interrupt(frame: &crate::syscall::SyscallFrame) {
    if !enabled() {
        return;
    }
    let ticks = crate::process::scheduler::ticks();
    let interval = interval();
    if interval > 1 && ticks % interval != 0 {
        return;
    }
    let Some(cpu) = current_cpu() else {
        return;
    };

    let from_user = (frame.iret_cs & 3) == 3;
    let task = crate::process::scheduler::current_task_clone_try();
    let (pid, tid, cr3) = match task.as_ref() {
        Some(task) => {
            // SAFETY: the process address-space slot only changes on exec; a
            // torn read of the diagnostic CR3 cannot corrupt the sample, and
            // taking `address_space_lock` here would block in IRQ context.
            let cr3 = unsafe { (*task.process.address_space.get()).cr3().as_u64() };
            (task.pid, task.tid, cr3)
        }
        None => (0, 0, 0),
    };

    let (frames, depth) = build_stack(
        frame.iret_rip,
        frame.iret_rsp,
        frame.rbp,
        from_user,
        &mut read_kernel_u64,
    );

    record(Sample {
        ticks,
        cpu: cpu as u16,
        pid,
        tid,
        rip: frame.iret_rip,
        rsp: frame.iret_rsp,
        rbp: frame.rbp,
        cr3,
        depth,
        frames,
    });
}

#[cfg(test)]
mod regression_tests {
    use super::*;

    #[test]
    fn unwind_rbp_near_address_limit_does_not_overflow() {
        let rbp = u64::MAX - 7; // 8-byte aligned kernel address
        let mut read = |addr: u64| {
            if addr == rbp {
                Some(0xffff_8000_0000_0000)
            } else {
                None
            }
        };
        let (frames, depth) = build_stack(
            0xffff_ffff_8000_1000,
            0xffff_8000_000f_0000,
            rbp,
            false,
            &mut read,
        );
        assert_eq!(depth, 1);
        assert_eq!(frames[0], 0xffff_ffff_8000_1000);
    }
}
