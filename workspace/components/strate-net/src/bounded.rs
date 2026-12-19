//! Bounded FIFO helper.
//!
//! The silo keeps several queues that a client can grow faster than the
//! network drains them (pending pings, queued ping replies). Pushing
//! through this helper makes the bound an invariant instead of something
//! each call site has to remember.

use alloc::vec::Vec;

/// Push `item` at the back of `queue`, dropping the oldest entries first
/// so that at most `max` entries are kept.
///
/// With `max == 0` nothing is stored: the item is dropped and the queue
/// is left empty.
pub fn push_bounded<T>(queue: &mut Vec<T>, item: T, max: usize) {
    if max == 0 {
        queue.clear();
        return;
    }
    while queue.len() >= max {
        queue.remove(0);
    }
    queue.push(item);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fuzz::Rng;
    use alloc::collections::VecDeque;

    #[test]
    fn keeps_the_most_recent_items() {
        let mut queue = Vec::new();
        for item in 0..10 {
            push_bounded(&mut queue, item, 3);
        }
        assert_eq!(queue, alloc::vec![7, 8, 9]);
    }

    #[test]
    fn zero_bound_stores_nothing() {
        let mut queue = alloc::vec![1, 2];
        push_bounded(&mut queue, 3, 0);
        assert!(queue.is_empty());
    }

    #[test]
    fn fuzz_matches_a_naive_model() {
        let mut rng = Rng::new(0xb0_0d);
        for _ in 0..64 {
            let max = rng.below(9);
            let mut queue: Vec<u32> = Vec::new();
            let mut model: VecDeque<u32> = VecDeque::new();
            for step in 0..200u32 {
                push_bounded(&mut queue, step, max);
                if max > 0 {
                    model.push_back(step);
                    while model.len() > max {
                        model.pop_front();
                    }
                } else {
                    model.clear();
                }
                assert!(queue.len() <= max);
                assert_eq!(
                    queue.iter().copied().collect::<Vec<_>>(),
                    model.iter().copied().collect::<Vec<_>>()
                );
            }
        }
    }
}
