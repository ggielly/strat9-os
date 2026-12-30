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

//! Per-CPU ordered timer queue with a fixed slot pool.

use crate::sync::SpinLock;
use alloc::boxed::Box;

pub const MAX_CPUS: usize = crate::arch::percpu::MAX_CPUS;
pub const MAX_SLOTS: usize = 256;
const NONE: u16 = u16::MAX;
const STATE_FREE: u8 = 0;
const STATE_QUEUED: u8 = 1;

pub type TimerCallback = fn(usize, u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Handle {
    pub cpu: u16,
    pub slot: u16,
    pub gen: u32,
}

impl Handle {
    pub const fn pack(self) -> u64 {
        ((self.gen as u64) << 32) | ((self.slot as u64) << 8) | self.cpu as u64
    }

    pub const fn unpack(raw: u64) -> Self {
        Self {
            cpu: (raw & 0xFF) as u16,
            slot: ((raw >> 8) & 0xFFFF) as u16,
            gen: (raw >> 32) as u32,
        }
    }
}

#[derive(Clone, Copy)]
struct Slot {
    deadline_ns: u64,
    period_ns: u64,
    arg: usize,
    func: Option<TimerCallback>,
    next: u16,
    prev: u16,
    gen: u32,
    state: u8,
}

impl Slot {
    const fn new() -> Self {
        Self {
            deadline_ns: 0,
            period_ns: 0,
            arg: 0,
            func: None,
            next: NONE,
            prev: NONE,
            gen: 0,
            state: STATE_FREE,
        }
    }
}

struct Inner {
    head: u16,
    tail: u16,
    free: u16,
    count: u32,
    slots: [Slot; MAX_SLOTS],
}

impl Inner {
    fn new() -> Self {
        let mut slots = [Slot::new(); MAX_SLOTS];
        let mut i = 0;
        while i + 1 < MAX_SLOTS {
            slots[i].next = (i + 1) as u16;
            i += 1;
        }
        Self {
            head: NONE,
            tail: NONE,
            free: 0,
            count: 0,
            slots,
        }
    }

    fn alloc_slot(&mut self) -> Option<u16> {
        if self.free == NONE {
            return None;
        }
        let idx = self.free;
        self.free = self.slots[idx as usize].next;
        Some(idx)
    }

    fn release_slot(&mut self, idx: u16) {
        let slot = &mut self.slots[idx as usize];
        slot.state = STATE_FREE;
        slot.func = None;
        slot.prev = NONE;
        slot.next = self.free;
        self.free = idx;
    }

    fn unlink(&mut self, idx: u16) {
        let (prev, next) = {
            let slot = &self.slots[idx as usize];
            (slot.prev, slot.next)
        };
        if prev == NONE {
            self.head = next;
        } else {
            self.slots[prev as usize].next = next;
        }
        if next == NONE {
            self.tail = prev;
        } else {
            self.slots[next as usize].prev = prev;
        }
        let slot = &mut self.slots[idx as usize];
        slot.prev = NONE;
        slot.next = NONE;
        slot.state = STATE_FREE;
    }

    fn insert(&mut self, idx: u16) {
        let deadline = self.slots[idx as usize].deadline_ns;
        let mut cur = self.head;
        let mut prev = NONE;
        while cur != NONE && self.slots[cur as usize].deadline_ns <= deadline {
            prev = cur;
            cur = self.slots[cur as usize].next;
        }
        {
            let slot = &mut self.slots[idx as usize];
            slot.prev = prev;
            slot.next = cur;
            slot.state = STATE_QUEUED;
        }
        if prev == NONE {
            self.head = idx;
        } else {
            self.slots[prev as usize].next = idx;
        }
        if cur == NONE {
            self.tail = idx;
        } else {
            self.slots[cur as usize].prev = idx;
        }
        self.count = self.count.saturating_add(1);
    }
}

#[repr(transparent)]
struct TimerQueue(SpinLock<Option<Box<Inner>>>);

impl TimerQueue {
    const fn new() -> Self {
        Self(SpinLock::new(None))
    }
}

static QUEUES: [TimerQueue; MAX_CPUS] = [const { TimerQueue::new() }; MAX_CPUS];

pub fn ensure_cpu(cpu: usize) {
    if cpu >= MAX_CPUS {
        return;
    }
    let mut guard = QUEUES[cpu].0.lock();
    if guard.is_none() {
        *guard = Some(Box::new(Inner::new()));
    }
}

#[derive(Clone, Copy)]
struct Due {
    arg: usize,
    deadline_ns: u64,
    func: TimerCallback,
}

impl Due {
    const fn empty() -> Self {
        Self {
            arg: 0,
            deadline_ns: 0,
            func: noop,
        }
    }
}

fn noop(_: usize, _: u64) {}

pub fn arm(
    cpu: usize,
    deadline_ns: u64,
    period_ns: u64,
    func: TimerCallback,
    arg: usize,
) -> Option<Handle> {
    if cpu >= MAX_CPUS {
        return None;
    }
    ensure_cpu(cpu);
    let mut guard = QUEUES[cpu].0.lock();
    let inner = guard.as_mut()?;
    let idx = inner.alloc_slot()?;
    let gen = inner.slots[idx as usize].gen.wrapping_add(1);
    {
        let slot = &mut inner.slots[idx as usize];
        slot.deadline_ns = deadline_ns;
        slot.period_ns = period_ns;
        slot.arg = arg;
        slot.func = Some(func);
        slot.gen = gen;
        slot.prev = NONE;
        slot.next = NONE;
    }
    inner.insert(idx);
    Some(Handle {
        cpu: cpu as u16,
        slot: idx,
        gen,
    })
}

pub fn cancel(handle: Handle) -> bool {
    let cpu = handle.cpu as usize;
    let idx = handle.slot;
    if cpu >= MAX_CPUS || idx as usize >= MAX_SLOTS {
        return false;
    }
    let mut guard = QUEUES[cpu].0.lock();
    let Some(inner) = guard.as_mut() else {
        return false;
    };
    let valid = {
        let slot = &inner.slots[idx as usize];
        slot.state == STATE_QUEUED && slot.gen == handle.gen
    };
    if !valid {
        return false;
    }
    inner.unlink(idx);
    inner.release_slot(idx);
    inner.count = inner.count.saturating_sub(1);
    true
}

pub fn next_deadline(cpu: usize) -> Option<u64> {
    if cpu >= MAX_CPUS {
        return None;
    }
    let guard = QUEUES[cpu].0.lock();
    let inner = guard.as_ref()?;
    if inner.head == NONE {
        None
    } else {
        Some(inner.slots[inner.head as usize].deadline_ns)
    }
}

pub fn next_after(cpu: usize, now: u64) -> Option<u64> {
    if cpu >= MAX_CPUS {
        return None;
    }
    let guard = QUEUES[cpu].0.lock();
    let inner = guard.as_ref()?;
    let mut cur = inner.head;
    while cur != NONE {
        let slot = &inner.slots[cur as usize];
        if slot.deadline_ns > now {
            return Some(slot.deadline_ns);
        }
        cur = slot.next;
    }
    None
}

pub fn expire(cpu: usize, now: u64) -> usize {
    if cpu >= MAX_CPUS {
        return 0;
    }
    let mut total = 0usize;
    loop {
        let mut due = [Due::empty(); 16];
        let mut count = 0usize;
        {
            let mut guard = QUEUES[cpu].0.lock();
            let Some(inner) = guard.as_mut() else {
                break;
            };
            while count < due.len() {
                let head = inner.head;
                if head == NONE {
                    break;
                }
                let deadline = inner.slots[head as usize].deadline_ns;
                if deadline > now {
                    break;
                }
                let slot = inner.slots[head as usize];
                let func = match slot.func {
                    Some(f) => f,
                    None => {
                        inner.unlink(head);
                        inner.release_slot(head);
                        inner.count = inner.count.saturating_sub(1);
                        continue;
                    }
                };
                if slot.period_ns != 0 {
                    let mut new_deadline = deadline.saturating_add(slot.period_ns);
                    if new_deadline <= now {
                        let steps = (now - deadline) / slot.period_ns + 1;
                        new_deadline = deadline
                            .saturating_add(slot.period_ns.saturating_mul(steps));
                    }
                    inner.unlink(head);
                    inner.slots[head as usize].deadline_ns = new_deadline;
                    inner.insert(head);
                    inner.count = inner.count.saturating_sub(1);
                } else {
                    inner.unlink(head);
                    inner.release_slot(head);
                    inner.count = inner.count.saturating_sub(1);
                }
                due[count] = Due {
                    arg: slot.arg,
                    deadline_ns: deadline,
                    func,
                };
                count += 1;
            }
        }
        if count == 0 {
            break;
        }
        for item in due.iter().take(count) {
            (item.func)(item.arg, item.deadline_ns);
        }
        total += count;
    }
    total
}

pub fn pending(cpu: usize) -> u32 {
    if cpu >= MAX_CPUS {
        return 0;
    }
    let guard = QUEUES[cpu].0.lock();
    guard.as_ref().map_or(0, |inner| inner.count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

    static FIRED: AtomicUsize = AtomicUsize::new(0);
    static LAST_ARG: AtomicUsize = AtomicUsize::new(0);
    static LAST_DEADLINE: AtomicU64 = AtomicU64::new(0);

    fn record(arg: usize, deadline: u64) {
        FIRED.fetch_add(1, Ordering::Relaxed);
        LAST_ARG.store(arg, Ordering::Relaxed);
        LAST_DEADLINE.store(deadline, Ordering::Relaxed);
    }

    #[test]
    fn ordered_expire_cancel_and_periodic() {
        let cpu = 28;
        let h1 = arm(cpu, 100, 0, record, 1).unwrap();
        let h2 = arm(cpu, 50, 0, record, 2).unwrap();
        let h3 = arm(cpu, 150, 0, record, 3).unwrap();
        assert_eq!(next_deadline(cpu), Some(50));
        assert_eq!(next_after(cpu, 50), Some(100));
        assert_eq!(expire(cpu, 49), 0);
        assert_eq!(expire(cpu, 60), 1);
        assert_eq!(LAST_ARG.load(Ordering::Relaxed), 2);
        assert_eq!(LAST_DEADLINE.load(Ordering::Relaxed), 50);
        assert!(cancel(h1));
        assert!(!cancel(h1));
        assert_eq!(pending(cpu), 1);
        assert_eq!(expire(cpu, 200), 1);
        assert_eq!(pending(cpu), 0);
        assert!(!cancel(h3));
        let _ = h2;

        FIRED.store(0, Ordering::Relaxed);
        let p = arm(cpu, 100, 50, record, 4).unwrap();
        assert_eq!(expire(cpu, 160), 1);
        assert_eq!(FIRED.load(Ordering::Relaxed), 1);
        assert_eq!(next_deadline(cpu), Some(200));
        assert_eq!(pending(cpu), 1);
        assert!(cancel(p));
        assert_eq!(pending(cpu), 0);
    }

    #[test]
    fn handle_pack_roundtrip() {
        let h = Handle {
            cpu: 17,
            slot: 42,
            gen: 0xDEAD_BEEF,
        };
        assert_eq!(Handle::unpack(h.pack()), h);
    }

    #[test]
    fn pool_exhaustion_and_generation_reuse() {
        let cpu = 27;
        let mut handles = [None; MAX_SLOTS];
        for slot in handles.iter_mut() {
            *slot = arm(cpu, 1000, 0, record, 9);
            assert!(slot.is_some());
        }
        assert!(arm(cpu, 1000, 0, record, 9).is_none());
        let first = handles[0].unwrap();
        for handle in handles.iter().flatten() {
            assert!(cancel(*handle));
        }
        assert_eq!(pending(cpu), 0);
        let reused = arm(cpu, 5, 0, record, 9).unwrap();
        assert!(cancel(reused));
        let reused2 = arm(cpu, 5, 0, record, 9).unwrap();
        assert_eq!(reused2.slot, reused.slot);
        assert_ne!(reused2.gen, reused.gen);
        assert!(!cancel(reused));
        assert!(cancel(reused2));
        let _ = first;
    }
}
