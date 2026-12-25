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

//! L2 : kernel sync primitives (FixedQueue, SpinLock) + namespace table.
//!
//! All code under test is the verbatim kernel source included by the
//! mirror; only IRQ gating is faked (single-threaded host).

use kernel_l2_tests::{
    namespace,
    sync::{waitqueue::wait_until_deadline_any, FixedQueue, SpinLock, WaitQueue},
};

// ===========================================================================
// FixedQueue: bounded ring with Result-preserving push
// ===========================================================================

#[test]
fn fixed_queue_push_pop_fifo_order() {
    let mut q: FixedQueue<u32, 4> = FixedQueue::new();
    assert!(q.is_empty());
    assert_eq!(q.len(), 0);

    q.push_back(1).expect("push 1");
    q.push_back(2).expect("push 2");
    q.push_back(3).expect("push 3");
    assert_eq!(q.len(), 3);

    assert_eq!(q.pop_front(), Some(1), "FIFO order violated");
    assert_eq!(q.pop_front(), Some(2));
    assert_eq!(q.pop_front(), Some(3));
    assert_eq!(q.pop_front(), None);
}

#[test]
fn fixed_queue_full_push_returns_value_back() {
    let mut q: FixedQueue<u8, 2> = FixedQueue::new();
    q.push_back(10).unwrap();
    q.push_back(20).unwrap();
    assert!(q.is_full());
    // Overflow must RETURN the value (not panic, not drop it).
    assert_eq!(q.push_back(30), Err(30));
    assert_eq!(q.len(), 2);
    assert_eq!(q.pop_front(), Some(10));
}

#[test]
fn fixed_queue_wraparound_after_pops() {
    let mut q: FixedQueue<usize, 4> = FixedQueue::new();
    for i in 0..4 {
        q.push_back(i).unwrap();
    }
    // Drain two → push two more → internal ring must wrap cleanly.
    assert_eq!(q.pop_front(), Some(0));
    assert_eq!(q.pop_front(), Some(1));
    q.push_back(100).unwrap();
    q.push_back(101).unwrap();
    assert!(q.is_full());
    assert_eq!(
        (&[2, 3, 100, 101].iter().collect::<Vec<_>>()[..]),
        &q.iter().collect::<Vec<_>>()
    );
}

#[test]
fn fixed_queue_get_and_back() {
    let mut q: FixedQueue<&str, 3> = FixedQueue::new();
    q.push_back("a").unwrap();
    q.push_back("b").unwrap();
    assert_eq!(q.get(0), Some(&"a"));
    assert_eq!(q.get(1), Some(&"b"));
    assert_eq!(q.get(2), None); // beyond len, inside capacity
    assert_eq!(q.back(), Some(&"b"));
    assert_eq!(q.pop_front(), Some("a"));
    assert_eq!(q.back(), Some(&"b"));
}

// ===========================================================================
// SpinLock (real kernel spinlock, IrqDisabled guardian faked at arch level)
// ===========================================================================

#[test]
fn spinlock_lock_unlock_mutates_state() {
    static LOCK: SpinLock<u32> = SpinLock::new(0);
    *LOCK.lock() = 42;
    assert_eq!(*LOCK.lock(), 42);
}

#[test]
fn spinlock_guard_writes_are_visible_after_release() {
    let lock: SpinLock<Vec<u32>> = SpinLock::new(Vec::new());
    for i in 0..16u32 {
        let mut g = lock.lock();
        g.push(i);
        drop(g);
    }
    assert_eq!(lock.lock().len(), 16);
}

// ===========================================================================
// WaitQueue multi-queue helper
// ===========================================================================

#[test]
fn wait_until_deadline_any_fast_path_returns_immediately() {
    let a = WaitQueue::new();
    let b = WaitQueue::new();
    let value = wait_until_deadline_any(&[&a, &b], None, || Some(42u32));
    assert_eq!(value, Some(42));
    assert_eq!(a.waiter_count(), 0);
    assert_eq!(b.waiter_count(), 0);
}

#[test]
fn wait_until_deadline_any_expired_deadline_returns_none() {
    let a = WaitQueue::new();
    let b = WaitQueue::new();
    let value = wait_until_deadline_any(&[&a, &b], Some(0), || None::<u32>);
    assert_eq!(value, None);
    assert_eq!(a.waiter_count(), 0);
    assert_eq!(b.waiter_count(), 0);
}

#[test]
fn wake_all_try_on_empty_queue_returns_zero() {
    let queue = WaitQueue::new();
    assert_eq!(queue.wake_all_try(), 0);
}

// ===========================================================================
// Namespace: Plan-9 style prefix→port binding table
// ===========================================================================

#[test]
fn namespace_bind_resolve_roundtrip() {
    namespace::bind("/net", 7, 100).expect("bind /net");
    let (port, remaining) = namespace::resolve("/net/tcp").expect("resolve /net/tcp");
    assert_eq!(port, 7);
    // resolve() returns (port, remaining-path-after-prefix).
    assert_eq!(remaining, "/tcp");

    // Longest-prefix wins: bind a deeper prefix and check it shadows.
    namespace::bind("/net/tcp", 8, 100).expect("bind /net/tcp");
    let (port2, remaining2) = namespace::resolve("/net/tcp/secure").expect("deep resolve");
    assert_eq!(port2, 8);
    assert_eq!(remaining2, "/secure");
}

#[test]
fn namespace_unbind_removes_binding() {
    namespace::bind("/tmp-test", 99, 100).expect("bind");
    assert!(namespace::unbind("/tmp-test").is_ok());
    assert!(namespace::resolve("/tmp-test").is_none());
    // Unbinding again must fail with BadHandle-like error, not panic.
    assert!(namespace::unbind("/tmp-test").is_err());
}

#[test]
fn namespace_rejects_invalid_paths() {
    assert!(namespace::bind("", 1, 100).is_err(), "empty path accepted");
    assert!(
        namespace::bind("relative", 1, 100).is_err(),
        "relative path accepted"
    );
}

#[test]
fn namespace_list_contains_bindings() {
    namespace::bind("/list-probe", 5, 100).expect("bind");
    let all = namespace::list_all_bindings();
    assert!(all.iter().any(|(p, port)| p == "/list-probe" && *port == 5));
}

#[test]
fn namespace_tracks_binder_identity() {
    namespace::bind("/own-probe", 11, 4242).expect("bind");
    assert_eq!(namespace::owner_of("/own-probe"), Some(4242));
    // Rebinding replaces the owner (hot restart of the same path).
    namespace::bind("/own-probe", 12, 4243).expect("rebind");
    assert_eq!(namespace::owner_of("/own-probe"), Some(4243));
    assert_eq!(namespace::owner_of("/absent-probe"), None);
    namespace::unbind("/own-probe").expect("unbind");
}

#[test]
fn namespace_release_owned_by_removes_only_that_owner() {
    namespace::bind("/owner-a/one", 1, 7001).expect("bind a1");
    namespace::bind("/owner-a/two", 2, 7001).expect("bind a2");
    namespace::bind("/owner-b/one", 3, 7002).expect("bind b1");

    namespace::release_owned_by(7001);

    assert!(namespace::resolve("/owner-a/one").is_none());
    assert!(namespace::resolve("/owner-a/two").is_none());
    assert!(namespace::resolve("/owner-b/one").is_some());
    namespace::unbind("/owner-b/one").expect("cleanup b1");
}
