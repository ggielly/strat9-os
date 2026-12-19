//! L2 : kernel RwLock (real kernel rwlock, IrqDisabled guardian faked at
//! the arch level).
//!
//! Covers exclusion, concurrent readers, writer preference, contended
//! `try_*` paths and guardian (IRQ flag) restoration.

use kernel_l2_tests::{
    arch::x86_64::{
        flags_restore_count, flags_save_count, last_restored_flags, reset_flags_tracking,
        FAKE_IF_FLAGS,
    },
    sync::RwLock,
};
use std::{
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

// ===========================================================================
// Basic semantics
// ===========================================================================

#[test]
fn rwlock_read_write_roundtrip() {
    let lock: RwLock<u32> = RwLock::new(1u32);
    assert_eq!(*lock.read(), 1);
    *lock.write() += 1;
    assert_eq!(*lock.read(), 2);
}

#[test]
fn rwlock_allows_multiple_readers() {
    let lock: RwLock<Vec<i32>> = RwLock::new(vec![10, 20, 30]);
    let a = lock.read();
    let b = lock.read();
    // Both reader slots are held at the same time.
    assert_eq!(a.len(), 3);
    assert_eq!(b[1], 20);
    drop(b);
    assert_eq!(a[2], 30);
}

#[test]
fn rwlock_write_is_exclusive() {
    let lock: RwLock<u32> = RwLock::new(0u32);
    let mut w = lock.write();
    *w = 5;
    assert!(lock.try_read().is_none(), "reader acquired under a writer");
    assert!(lock.try_write().is_none(), "second writer acquired");
    drop(w);
    assert_eq!(*lock.read(), 5);
}

#[test]
fn rwlock_try_locks_report_contention() {
    let lock: RwLock<()> = RwLock::new(());

    // Uncontended try_write succeeds, then releases at end of statement.
    assert!(lock.try_write().is_some());

    let r1 = lock.try_read().expect("uncontended try_read");
    let r2 = lock.try_read().expect("second concurrent reader");
    assert!(
        lock.try_write().is_none(),
        "writer acquired while readers hold the lock"
    );
    drop(r1);
    drop(r2);

    let w = lock.try_write().expect("writer after all readers dropped");
    drop(w);
}

// ===========================================================================
// Fairness / concurrency
// ===========================================================================

#[test]
fn rwlock_waiting_writer_blocks_new_readers() {
    let lock: RwLock<u32> = RwLock::new(0u32);
    // Keep one reader slot for the whole test: the writer cannot proceed.
    let reader = lock.read();

    let (tx, rx) = mpsc::channel();
    let lock_ref = &lock;
    thread::scope(|s| {
        s.spawn(move || {
            let mut w = lock_ref.write();
            *w = 42;
            tx.send(()).expect("main thread dropped the receiver");
        });

        // Poll try_read until the writer has published its intent: from then
        // on try_read must fail. Before that it may succeed, so retry.
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if lock.try_read().is_none() {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "writer never became pending (writer bit never observed)"
            );
            thread::yield_now();
        }

        // The writer is now waiting; a newcomer must not bypass it.
        assert!(
            lock.try_read().is_none(),
            "new reader bypassed a waiting writer"
        );

        drop(reader);
        rx.recv_timeout(Duration::from_secs(5))
            .expect("writer never acquired the lock");
    });
    assert_eq!(*lock.read(), 42);
}

#[test]
fn rwlock_writers_serialize_across_threads() {
    let lock: RwLock<u64> = RwLock::new(0u64);
    thread::scope(|s| {
        for _ in 0..4 {
            s.spawn(|| {
                for _ in 0..500 {
                    *lock.write() += 1;
                }
            });
        }
    });
    assert_eq!(*lock.read(), 2000, "lost update: writers overlapped");
}

#[test]
fn rwlock_readers_never_observe_torn_writes() {
    // Invariant: both fields change together under the write guard.
    let lock: RwLock<(u64, u64)> = RwLock::new((0u64, 0u64));
    thread::scope(|s| {
        s.spawn(|| {
            for _ in 0..2000 {
                let mut w = lock.write();
                w.0 += 1;
                w.1 += 1;
            }
        });
        for _ in 0..2 {
            s.spawn(|| {
                for _ in 0..2000 {
                    let r = lock.read();
                    assert_eq!(r.0, r.1, "reader observed a torn write");
                }
            });
        }
    });
}

// ===========================================================================
// Guardian / IRQ restoration
// ===========================================================================

#[test]
fn rwlock_restores_guardian_state_exactly_once() {
    let lock: RwLock<u32> = RwLock::new(0u32);

    // One successful read acquisition: enter once, exit once on drop.
    reset_flags_tracking();
    {
        let r = lock.read();
        assert_eq!(*r, 0);
        assert_eq!(flags_save_count(), 1);
        assert_eq!(flags_restore_count(), 0, "restored while guard alive");
    }
    assert_eq!(flags_restore_count(), 1);
    assert_eq!(last_restored_flags(), FAKE_IF_FLAGS);

    // Failed try_* paths must restore immediately, and exactly once each.
    reset_flags_tracking();
    let w = lock.write();
    assert!(lock.try_read().is_none());
    assert!(lock.try_write().is_none());
    assert_eq!(flags_save_count(), 3, "write + two failed try_*");
    assert_eq!(flags_restore_count(), 2, "failed try_* must restore");
    drop(w);
    assert_eq!(flags_restore_count(), 3);
    assert_eq!(last_restored_flags(), FAKE_IF_FLAGS);

    // Nested readers: one restore per guard, in LIFO order.
    reset_flags_tracking();
    let a = lock.read();
    let b = lock.read();
    assert_eq!(flags_save_count(), 2);
    drop(b);
    assert_eq!(flags_restore_count(), 1);
    drop(a);
    assert_eq!(flags_restore_count(), 2);
}
