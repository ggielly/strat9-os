//! Runtime tests for the real kernel `RwLock` protocol. `src/sync/rwlock.rs` is
//! included verbatim, so these exercise the shipping implementation.

use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc,
    },
    thread,
    time::{Duration, Instant},
};

use kernel_lock_tests::sync::RwLock;

#[test]
fn basic() {
    let lock = RwLock::new(5u64);

    {
        let r = lock.read();
        assert_eq!(*r, 5);
        let _: &kernel_lock_tests::sync::IrqDisabledToken = r.token();
    }
    {
        let r = lock.try_read().expect("try_read on free lock");
        assert_eq!(*r, 5);
    }
    {
        let mut w = lock.write();
        assert_eq!(*w, 5);
        *w = 7;
    }
    {
        let mut w = lock.try_write().expect("try_write on free lock");
        *w = 9;
    }
    assert_eq!(*lock.read(), 9);

    // Held read guard blocks a writer but still allows another reader.
    let g = lock.read();
    assert!(
        lock.try_write().is_none(),
        "try_write must fail under a reader"
    );
    assert!(
        lock.try_read().is_some(),
        "try_read must succeed under a reader"
    );
    drop(g);

    // Held write guard blocks both.
    let w = lock.write();
    assert!(
        lock.try_read().is_none(),
        "try_read must fail under a writer"
    );
    assert!(
        lock.try_write().is_none(),
        "try_write must fail under a writer"
    );
    drop(w);

    assert_eq!(lock.owner_cpu(), usize::MAX);
    assert_eq!(lock.reader_count(), 0);
    assert!(!lock.is_write_pending());
}

#[test]
fn writer_is_not_starved() {
    let lock: Arc<RwLock<u64>> = Arc::new(RwLock::new(0u64));
    let stop = Arc::new(AtomicBool::new(false));

    let mut readers = Vec::new();
    for _ in 0..8 {
        let lock = Arc::clone(&lock);
        let stop = Arc::clone(&stop);
        readers.push(thread::spawn(move || {
            // Loop for ~300 ms: acquire, hold briefly, release.
            let deadline = Instant::now() + Duration::from_millis(300);
            while !stop.load(Ordering::Relaxed) && Instant::now() < deadline {
                let _g = lock.read();
                core::hint::spin_loop();
                thread::sleep(Duration::from_micros(50));
            }
        }));
    }

    let (tx, rx) = mpsc::channel();
    let writer_lock = Arc::clone(&lock);
    let writer_stop = Arc::clone(&stop);
    thread::spawn(move || {
        for i in 0..200u64 {
            *writer_lock.write() = i;
        }
        writer_stop.store(true, Ordering::Relaxed);
        tx.send(()).unwrap();
    });

    assert!(
        rx.recv_timeout(Duration::from_secs(5)).is_ok(),
        "writer starved: did not complete 200 acquisitions within 5s"
    );
    stop.store(true, Ordering::Relaxed);
    for r in readers {
        r.join().unwrap();
    }
}

#[test]
fn reentrant_read_survives_pending_writer() {
    let lock: Arc<RwLock<u64>> = Arc::new(RwLock::new(0u64));

    let (ready_tx, ready_rx) = mpsc::channel();
    let (done_tx, done_rx) = mpsc::channel();

    let helper_lock = Arc::clone(&lock);
    let helper = thread::spawn(move || {
        // Hold an outer read guard, then re-enter `read()` while a writer waits.
        let g1 = helper_lock.read();
        ready_tx.send(()).unwrap();

        let deadline = Instant::now() + Duration::from_secs(2);
        while !helper_lock.is_write_pending() {
            assert!(Instant::now() < deadline, "writer never became pending");
            core::hint::spin_loop();
        }

        // Must not deadlock: the pending budget lets the already-holding reader
        // through instead of waiting forever on a writer that waits for it.
        let g2 = helper_lock.read();
        done_tx.send(()).unwrap();
        drop(g2);
        drop(g1);
    });

    ready_rx
        .recv_timeout(Duration::from_secs(1))
        .expect("helper failed to acquire the initial read guard");

    let (writer_tx, writer_rx) = mpsc::channel();
    let writer_lock = Arc::clone(&lock);
    let writer = thread::spawn(move || {
        let _g = writer_lock.write();
        writer_tx.send(()).unwrap();
    });

    assert!(
        done_rx.recv_timeout(Duration::from_secs(2)).is_ok(),
        "reentrant read deadlocked behind a pending writer"
    );
    assert!(
        writer_rx.recv_timeout(Duration::from_secs(2)).is_ok(),
        "writer did not acquire after the read guards were released"
    );
    writer.join().unwrap();
    helper.join().unwrap();
}

#[derive(Clone, Copy)]
struct Payload {
    a: u64,
    b: u64,
}

#[test]
fn mutual_exclusion() {
    let lock: Arc<RwLock<Payload>> = Arc::new(RwLock::new(Payload { a: 0, b: 0 }));
    let (tx, rx) = mpsc::channel();

    let mut handles = Vec::new();

    for _ in 0..4 {
        let lock = Arc::clone(&lock);
        let tx = tx.clone();
        handles.push(thread::spawn(move || {
            for _ in 0..5_000 {
                let mut w = lock.write();
                w.a = w.a.wrapping_add(1);
                w.b = w.b.wrapping_add(1);
            }
            tx.send(()).unwrap();
        }));
    }

    for _ in 0..4 {
        let lock = Arc::clone(&lock);
        let tx = tx.clone();
        handles.push(thread::spawn(move || {
            for _ in 0..5_000 {
                let r = lock.read();
                assert_eq!(r.a, r.b, "reader observed a torn write");
            }
            tx.send(()).unwrap();
        }));
    }
    drop(tx);

    let deadline = Instant::now() + Duration::from_secs(10);
    for _ in 0..handles.len() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        rx.recv_timeout(remaining)
            .expect("mutual_exclusion workers did not finish within 10s");
    }
    for h in handles {
        h.join().unwrap();
    }

    let final_state = lock.read();
    assert_eq!(final_state.a, 20_000);
    assert_eq!(final_state.b, 20_000);
}
