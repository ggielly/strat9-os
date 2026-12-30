# Kernel Workqueue

Minimal single-worker workqueue primitive for strat9-os kernel code.
Source: `workspace/kernel/src/process/workqueue.rs`.

## Usage

```rust
use crate::process::workqueue::WorkQueue;

let queue = WorkQueue::new("my-worker")?;

queue.queue(|| {
    // Runs on the queue's worker kthread, outside the queue lock.
});

// Queue more work; later calls after a flush reuse the same worker.
queue.queue(|| { /* ... */ });
queue.flush(); // returns once all queued work has completed

drop(queue); // requests shutdown; does not block
```

`queue` returns `false` once the queue has been stopped.

## Invariants

- **One worker per queue:** `WorkQueue::new` spawns exactly one kthread via
  `kthread::spawn`.
- **FIFO:** jobs are popped and executed in the order they were queued.
- **Sleepable:** jobs run in task context and may block, sleep, or wait on
  other kernel primitives. They execute outside the queue's spinlock.
- **Race-free wait/wake:** the worker waits with `WaitQueue::wait_until`,
  re-checking the queue/stop condition under the state lock.
- **`flush` semantics:** blocks until all queued and running jobs have
  completed (`pending == 0`).
- **Flush-from-worker deadlock:** calling `flush` from a job executing on the
  same workqueue deadlocks, because the worker would wait for its own job to
  finish.
- **Drop contract:** `Drop for WorkQueue` sets the stop flag, wakes the
  worker, and returns without waiting. Any currently running job finishes on
  the worker's own `Arc<Inner>`; still-queued jobs are dropped when the worker
  exits and releases that `Arc`. The worker never holds a reference to the
  `WorkQueue` wrapper, so teardown cannot leave a dangling reference.
- **Unbounded queue:** jobs are stored in a `VecDeque<Box<dyn FnOnce() + Send>>`
  with no capacity limit. Allocation failure (OOM) aborts/panics according to
  the kernel allocator; there is no backpressure.
- **No cancellation:** individual queued jobs cannot be removed or cancelled.

## Non-goals

- Per-CPU workqueue pools or load balancing.
- Unbound workqueues with an arbitrary worker hash.
- Linux `WQ_*` flags (ordering, mem-reclaim, highpri, CPU intensive, etc.).
- Real-time or bottom-half / softirq execution contexts.
- Job cancellation, barriers, or priority ordering.
- Queue bounds or backpressure.

## TODO

Tracked by GitLab issue
[#97](https://git.strat9-os.org/strat9-os/strat9-os/-/issues/97):

- [ ] Bound queue length / add backpressure once a caller needs it.
- [ ] Per-CPU worker pools and scheduling policy.
- [ ] Unbound workqueues with worker hash and dynamic worker scaling.
- [ ] `WQ_*`-style flags if kernel subsystems require them.
- [ ] RT / BH execution variants.
- [ ] Work cancellation and flush/cancel semantics.
- [ ] Additional selftest coverage for concurrent producers and stop races.
