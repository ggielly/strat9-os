//! Per-silo CPU control: proportional shares and bandwidth quota.
//!
//! Mirrors the two CPU knobs of `SiloConfig` on top of the existing
//! multi-class scheduler:
//!
//! - `cpu_shares`: relative weight.  A silo's shares scale the CFS weight of
//!   every FAIR task that belongs to it (`weight = nice_weight * shares /
//!   DEFAULT_SHARES`).  Within one runqueue, two silos with shares `100` and
//!   `200` therefore receive CPU in a `1:2` ratio (flat model, no hierarchy).
//! - `cpu_quota_us` / `cpu_period_us`: CFS-style bandwidth control.  The
//!   silo may execute at most `quota` ticks per `period` ticks; when the
//!   quota is exhausted its tasks are skipped by the pick path until the
//!   next period replenishes the budget.
//!
//! # Granularity
//!
//! Charges happen once per timer tick, so microseconds are converted to
//! ticks rounding up: at `TIMER_HZ = 100` (10 ms/tick) any quota or period
//! below 10 ms collapses to a single tick.  Configure values that are
//! meaningful at tick granularity (e.g. period 100 ms, quota 20 ms).
//!
//! # Locking
//!
//! The table below is lock-free (atomics only) so it can be read from the
//! pick path while `LOCAL_SCHEDULERS[cpu]` is held.  It is *never* touched
//! while `SILO_MANAGER` is held: the slow path resolves a task's silo with
//! `crate::silo::try_silo_id_for_task` (non-blocking) from a safe point,
//! then updates the table.  Reading the table never takes a lock.
//!
//! # Slots are never reclaimed
//!
//! SIDs are retired, never reused (`SiloManager::retired_sids`), so a slot
//! that outlives its silo can never misattribute CPU time to a future silo.
//! Once all [`SLOT_COUNT`] slots are occupied, accounting for new silos
//! stops (they keep the default weight and no quota); the table is sized so
//! this only happens after a very long-lived system has created hundreds of
//! silos.

use crate::process::{sched::SchedClassId, task::Task};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

// ---------------------------------------------------------------------------
// Tunables (shared with SiloConfig validation)
// ---------------------------------------------------------------------------

/// Default weight when a silo does not configure `cpu_shares`
/// (same value as the CFS default and Linux's `cpu.shares` default).
pub const DEFAULT_SHARES: u32 = 1024;
/// Smallest accepted `cpu_shares` (Linux `MIN_SHARES`).
pub const MIN_SHARES: u32 = 2;
/// Largest accepted `cpu_shares` (Linux `MAX_SHARES`).
pub const MAX_SHARES: u32 = 262_144;
/// Smallest accepted `cpu_period_us` (one millisecond).
pub const MIN_PERIOD_US: u64 = 1_000;
/// Largest accepted `cpu_period_us` (one second).
pub const MAX_PERIOD_US: u64 = 1_000_000;
/// Smallest accepted `cpu_quota_us` when a quota is configured.
pub const MIN_QUOTA_US: u64 = 1_000;

/// Number of per-silo control blocks.  Must be a power of two.
pub const SLOT_COUNT: usize = 128;
const SLOT_MASK: usize = SLOT_COUNT - 1;

// ---------------------------------------------------------------------------
// Control block
// ---------------------------------------------------------------------------

/// One per-silo CPU control block.
///
/// All fields are atomics so the pick path can sample them while holding a
/// `LOCAL` scheduler lock without acquiring any other lock.
struct SiloCpuSlot {
    /// Silo id, `0` when the slot is free.
    key: AtomicU32,
    /// Effective shares (already normalised, never `0`).
    shares: AtomicU32,
    /// Quota in ticks (`0` = unlimited).
    quota_ticks: AtomicU64,
    /// Period in ticks (`0` = unlimited).
    period_ticks: AtomicU64,
    /// Tick at which the current period started (`0` = not armed yet).
    period_start: AtomicU64,
    /// Ticks consumed in the current period.
    period_used: AtomicU64,
    /// Total ticks consumed by the silo (monotonic usage counter).
    total_ticks: AtomicU64,
    /// Number of times the silo entered the throttled state.
    throttle_events: AtomicU64,
    /// Whether the silo is currently throttled.
    throttled: AtomicBool,
}

impl SiloCpuSlot {
    const fn new() -> Self {
        Self {
            key: AtomicU32::new(0),
            shares: AtomicU32::new(DEFAULT_SHARES),
            quota_ticks: AtomicU64::new(0),
            period_ticks: AtomicU64::new(0),
            period_start: AtomicU64::new(0),
            period_used: AtomicU64::new(0),
            total_ticks: AtomicU64::new(0),
            throttle_events: AtomicU64::new(0),
            throttled: AtomicBool::new(false),
        }
    }
}

/// Per-silo CPU control table.  See the module docs for the lifetime rules.
static SILO_CPU_SLOTS: [SiloCpuSlot; SLOT_COUNT] = [const { SiloCpuSlot::new() }; SLOT_COUNT];

// ---------------------------------------------------------------------------
// Table lookup
// ---------------------------------------------------------------------------

#[inline]
fn home_index(silo_id: u32) -> usize {
    ((silo_id.wrapping_mul(0x9E37_79B1) as usize) ^ (silo_id as usize >> 16)) & SLOT_MASK
}

/// Find the slot for `silo_id`, if it has been created.
fn lookup(silo_id: u32) -> Option<&'static SiloCpuSlot> {
    let mut idx = home_index(silo_id);
    for _ in 0..SLOT_COUNT {
        let key = SILO_CPU_SLOTS[idx].key.load(Ordering::Acquire);
        if key == silo_id {
            return Some(&SILO_CPU_SLOTS[idx]);
        }
        if key == 0 {
            return None;
        }
        idx = (idx + 1) & SLOT_MASK;
    }
    None
}

/// Find or create the slot for `silo_id`.  Returns `None` when the table is
/// full.
fn lookup_or_insert(silo_id: u32) -> Option<&'static SiloCpuSlot> {
    if silo_id == 0 {
        return None;
    }
    let mut idx = home_index(silo_id);
    for _ in 0..SLOT_COUNT {
        let key = SILO_CPU_SLOTS[idx].key.load(Ordering::Acquire);
        if key == silo_id {
            return Some(&SILO_CPU_SLOTS[idx]);
        }
        if key == 0 {
            match SILO_CPU_SLOTS[idx].key.compare_exchange(
                0,
                silo_id,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(&SILO_CPU_SLOTS[idx]),
                Err(observed) if observed == silo_id => return Some(&SILO_CPU_SLOTS[idx]),
                Err(_) => { /* another silo won the slot: keep probing */ }
            }
        }
        idx = (idx + 1) & SLOT_MASK;
    }
    None
}

// ---------------------------------------------------------------------------
// Configuration and accounting
// ---------------------------------------------------------------------------

/// Convert microseconds to scheduler ticks, rounding up so a non-zero
/// request never collapses to zero.  At `TIMER_HZ = 100` one tick is
/// 10 ms, so sub-tick quotas are rounded up to a single tick (documented
/// granularity limit).
pub fn us_to_ticks(us: u64) -> u64 {
    let hz = crate::arch::timer::TIMER_HZ as u64;
    us.saturating_mul(hz).div_ceil(1_000_000)
}

/// Normalise a configured shares value: `0` (unset) maps to the default and
/// out-of-range values are clamped.
pub fn normalize_shares(shares: u32) -> u32 {
    if shares == 0 {
        DEFAULT_SHARES
    } else {
        shares.clamp(MIN_SHARES, MAX_SHARES)
    }
}

/// Scale a FAIR base weight by silo shares.
#[inline]
pub fn scale_weight(base_weight: u64, shares: u32) -> u64 {
    base_weight
        .saturating_mul(normalize_shares(shares) as u64)
        .saturating_div(DEFAULT_SHARES as u64)
        .max(1)
}

/// Store a silo's CPU configuration in its slot, resetting the current
/// period only when the quota or period actually changed.
fn configure(slot: &SiloCpuSlot, shares: u32, quota_us: u64, period_us: u64, now: u64) {
    slot.shares
        .store(normalize_shares(shares), Ordering::Relaxed);
    let quota_ticks = if quota_us == 0 {
        0
    } else {
        us_to_ticks(quota_us).max(1)
    };
    let period_ticks = if period_us == 0 {
        0
    } else {
        us_to_ticks(period_us).max(1)
    };
    let old_quota = slot.quota_ticks.load(Ordering::Relaxed);
    let old_period = slot.period_ticks.load(Ordering::Relaxed);
    if old_quota != quota_ticks || old_period != period_ticks {
        slot.quota_ticks.store(quota_ticks, Ordering::Relaxed);
        slot.period_ticks.store(period_ticks, Ordering::Relaxed);
        slot.period_start.store(now, Ordering::Relaxed);
        slot.period_used.store(0, Ordering::Relaxed);
        slot.throttled.store(false, Ordering::Relaxed);
    }
}

/// Replenish the budget when the current period has elapsed.
///
/// Best-effort and lock-free: a CPU that loses the `period_start` CAS may
/// charge at most one tick to the old period.  This bounded drift is
/// preferable to a lock in the pick path.
fn refresh(slot: &SiloCpuSlot, now: u64) {
    let quota = slot.quota_ticks.load(Ordering::Relaxed);
    let period = slot.period_ticks.load(Ordering::Relaxed);
    if quota == 0 || period == 0 {
        // No bandwidth limit.  `configure` clears `throttled` when the
        // quota is removed, so nothing to do on this path.
        return;
    }
    let start = slot.period_start.load(Ordering::Relaxed);
    if start == 0 {
        // Arm the period lazily on the first observation.
        let _ = slot
            .period_start
            .compare_exchange(0, now, Ordering::AcqRel, Ordering::Relaxed);
        return;
    }
    if now >= start.saturating_add(period) {
        let advance = ((now - start) / period) * period;
        if slot
            .period_start
            .compare_exchange(start, start + advance, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            slot.period_used.store(0, Ordering::Relaxed);
            slot.throttled.store(false, Ordering::Relaxed);
        }
    }
}

/// Charge one tick to the slot and throttle it when the quota is exhausted.
fn charge(slot: &SiloCpuSlot, now: u64) {
    slot.total_ticks.fetch_add(1, Ordering::Relaxed);
    refresh(slot, now);
    let quota = slot.quota_ticks.load(Ordering::Relaxed);
    if quota == 0 {
        return;
    }
    let used = slot.period_used.fetch_add(1, Ordering::Relaxed) + 1;
    if used >= quota && !slot.throttled.swap(true, Ordering::Relaxed) {
        slot.throttle_events.fetch_add(1, Ordering::Relaxed);
    }
}

/// Effective throttle state.
///
/// The raw flag can stay set for one period after a concurrent replenish
/// reset the usage counter, so it is only trusted while the counter still
/// shows an exhausted budget.
#[inline]
fn effective_throttled(slot: &SiloCpuSlot) -> bool {
    let quota = slot.quota_ticks.load(Ordering::Relaxed);
    quota != 0
        && slot.throttled.load(Ordering::Relaxed)
        && slot.period_used.load(Ordering::Relaxed) >= quota
}

/// Account one tick of the current task to its silo.
///
/// Called from the deferred per-task accounting path **after** the `LOCAL`
/// scheduler lock has been released, so taking `SILO_MANAGER` via
/// `try_lock` cannot invert the lock order.
pub fn account_tick(task: &Task, class: SchedClassId) {
    if class == SchedClassId::Idle {
        return;
    }
    let Some(silo_id) = crate::silo::try_silo_id_for_task(task.id) else {
        return;
    };
    // Cached so the pick path can resolve the silo without SILO_MANAGER.
    task.silo_id.store(silo_id, Ordering::Relaxed);
    let Some(slot) = lookup_or_insert(silo_id) else {
        return;
    };
    let now = ticks();
    if let Some((shares, quota_us, period_us)) = crate::silo::try_silo_cpu_config(silo_id) {
        configure(slot, shares, quota_us, period_us, now);
    }
    charge(slot, now);
}

/// Periodic sweep: replenish every silo whose period elapsed, and request a
/// reschedule when a throttled silo becomes runnable again.
///
/// Runs once per timer tick on every CPU (from deferred work), including when
/// the current task belongs to no silo, so a period rollover is never missed
/// while a silo is throttled.
pub fn tick_sweep() {
    let now = ticks();
    for slot in SILO_CPU_SLOTS.iter() {
        if slot.key.load(Ordering::Relaxed) == 0 {
            continue;
        }
        let was_throttled = effective_throttled(slot);
        refresh(slot, now);
        if was_throttled && !effective_throttled(slot) {
            // The silo's tasks are still queued: make sure this CPU
            // re-evaluates them promptly.
            super::request_force_resched_hint(crate::arch::percpu::current_cpu_index());
        }
    }
}

/// Effective shares of a task's silo (default when unknown).
#[inline]
pub fn share_factor(task: &Task) -> u32 {
    let silo_id = task.silo_id.load(Ordering::Relaxed);
    if silo_id == 0 {
        return DEFAULT_SHARES;
    }
    match lookup(silo_id) {
        Some(slot) => normalize_shares(slot.shares.load(Ordering::Relaxed)),
        None => DEFAULT_SHARES,
    }
}

/// Whether the task's silo is currently throttled.
///
/// Lock-free: reads the per-silo slot and refreshes the period.  Safe from
/// the pick path while a `LOCAL` lock is held.
#[inline]
pub fn task_throttled(task: &Task) -> bool {
    let silo_id = task.silo_id.load(Ordering::Relaxed);
    if silo_id == 0 {
        return false;
    }
    let Some(slot) = lookup(silo_id) else {
        return false;
    };
    refresh(slot, ticks());
    effective_throttled(slot)
}

/// Snapshot of a silo's CPU usage counters.
#[derive(Debug, Clone, Copy, Default)]
pub struct SiloCpuStats {
    /// Total ticks consumed by the silo (all non-idle classes).
    pub usage_ticks: u64,
    /// Ticks consumed in the current quota period.
    pub period_used_ticks: u64,
    /// Configured quota in ticks (`0` = unlimited).
    pub quota_ticks: u64,
    /// Configured period in ticks (`0` = unset).
    pub period_ticks: u64,
    /// Whether the silo is currently throttled.
    pub throttled: bool,
    /// Number of throttle transitions.
    pub throttle_events: u64,
}

/// Read a silo's CPU usage counters, if the scheduler has seen it run.
pub fn stats(silo_id: u32) -> Option<SiloCpuStats> {
    let slot = lookup(silo_id)?;
    refresh(slot, ticks());
    Some(SiloCpuStats {
        usage_ticks: slot.total_ticks.load(Ordering::Relaxed),
        period_used_ticks: slot.period_used.load(Ordering::Relaxed),
        quota_ticks: slot.quota_ticks.load(Ordering::Relaxed),
        period_ticks: slot.period_ticks.load(Ordering::Relaxed),
        throttled: effective_throttled(slot),
        throttle_events: slot.throttle_events.load(Ordering::Relaxed),
    })
}

/// CPU usage ticks of a silo (`0` when never accounted).
pub fn usage_ticks(silo_id: u32) -> u64 {
    stats(silo_id).map(|s| s.usage_ticks).unwrap_or(0)
}

#[inline]
fn ticks() -> u64 {
    super::ticks()
}

// ---------------------------------------------------------------------------
// Self-test
// ---------------------------------------------------------------------------

/// Deterministic self-test of the shares/quota arithmetic.
///
/// Runs in the selftest ISO; uses a private SID that no real silo can own.
#[cfg(feature = "selftest")]
pub fn selftest() -> bool {
    const TEST_SID: u32 = 0xDEAD_BEEF;
    let Some(slot) = lookup_or_insert(TEST_SID) else {
        return false;
    };
    // Deterministic start even if the selftest ever runs twice.
    slot.period_start.store(0, Ordering::Relaxed);
    slot.period_used.store(0, Ordering::Relaxed);
    slot.throttled.store(false, Ordering::Relaxed);
    let base_usage = slot.total_ticks.load(Ordering::Relaxed);

    let now = 1_000_000u64;
    configure(slot, 2048, 20_000, 100_000, now);

    // 2048 shares = 2x the default weight.
    let shares_ok = scale_weight(1024, slot.shares.load(Ordering::Relaxed)) == 2048;
    // 20 ms -> 2 ticks, 100 ms -> 10 ticks at TIMER_HZ=100.
    let quota_ok = slot.quota_ticks.load(Ordering::Relaxed) == us_to_ticks(20_000);
    let period_ok = slot.period_ticks.load(Ordering::Relaxed) == us_to_ticks(100_000);

    // Consume the whole quota: two ticks.
    charge(slot, now);
    charge(slot, now);
    let throttled_ok = slot.throttled.load(Ordering::Relaxed);

    // Still inside the period: stays throttled.
    refresh(slot, now + 5);
    let stays_ok = slot.throttled.load(Ordering::Relaxed);

    // Period elapsed: replenished and unthrottled.
    refresh(slot, now + 10);
    let replenish_ok =
        !slot.throttled.load(Ordering::Relaxed) && slot.period_used.load(Ordering::Relaxed) == 0;

    // Usage counter kept the two charged ticks across the replenish.
    let usage_ok = slot.total_ticks.load(Ordering::Relaxed) == base_usage + 2;

    shares_ok && quota_ok && period_ok && throttled_ok && stays_ok && replenish_ok && usage_ok
}
