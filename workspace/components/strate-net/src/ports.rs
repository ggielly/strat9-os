//! Ephemeral port allocation.
//!
//! Kept pure (`in_use` is a closure) so the wrap-around and exhaustion
//! behaviour can be unit-tested without a socket set.

/// First ephemeral port (IANA dynamic range).
pub const EPHEMERAL_BASE: u16 = 49_152;
/// Size of the ephemeral range: 65535 - 49152 + 1.
pub const EPHEMERAL_COUNT: usize = 16_384;

/// First free port in the ephemeral range, starting at `start` and
/// wrapping around. Returns `None` when the whole range is in use.
pub fn alloc_ephemeral_port(start: usize, mut in_use: impl FnMut(u16) -> bool) -> Option<u16> {
    let start = start % EPHEMERAL_COUNT;
    for step in 0..EPHEMERAL_COUNT {
        let port = EPHEMERAL_BASE + ((start + step) % EPHEMERAL_COUNT) as u16;
        if !in_use(port) {
            return Some(port);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_port_when_nothing_is_used() {
        assert_eq!(alloc_ephemeral_port(0, |_| false), Some(EPHEMERAL_BASE));
    }

    #[test]
    fn skips_ports_in_use() {
        let used = [EPHEMERAL_BASE, EPHEMERAL_BASE + 1, EPHEMERAL_BASE + 2];
        assert_eq!(
            alloc_ephemeral_port(0, |p| used.contains(&p)),
            Some(EPHEMERAL_BASE + 3)
        );
    }

    #[test]
    fn wraps_around_the_range() {
        // Everything below the last port is taken; the search must wrap.
        let last = EPHEMERAL_BASE + (EPHEMERAL_COUNT - 1) as u16;
        assert_eq!(alloc_ephemeral_port(0, |p| p != last), Some(last));
    }

    #[test]
    fn start_offset_is_applied_and_wrapped() {
        assert_eq!(
            alloc_ephemeral_port(EPHEMERAL_COUNT + 5, |_| false),
            Some(EPHEMERAL_BASE + 5)
        );
    }

    #[test]
    fn exhausted_range_returns_none() {
        assert_eq!(alloc_ephemeral_port(0, |_| true), None);
    }

    #[test]
    fn fuzz_matches_the_naive_scan() {
        let mut rng = crate::fuzz::Rng::new(0x9012);
        for _ in 0..500 {
            let start = rng.below(EPHEMERAL_COUNT * 2);
            let mut used = [false; EPHEMERAL_COUNT];
            for _ in 0..rng.below(64) {
                used[rng.below(EPHEMERAL_COUNT)] = true;
            }
            let expected = (0..EPHEMERAL_COUNT)
                .map(|step| EPHEMERAL_BASE + ((start + step) % EPHEMERAL_COUNT) as u16)
                .find(|port| !used[(port - EPHEMERAL_BASE) as usize]);
            assert_eq!(alloc_ephemeral_port(start, |port| used[(port - EPHEMERAL_BASE) as usize]), expected);
        }
    }

    #[test]
    fn successive_allocations_are_unique() {
        let mut rng = crate::fuzz::Rng::new(0x77);
        for _ in 0..3 {
            let start = rng.below(EPHEMERAL_COUNT);
            let mut used = alloc::collections::BTreeSet::new();
            for _ in 0..2048 {
                let port = alloc_ephemeral_port(start, |port| used.contains(&port))
                    .expect("ephemeral range cannot be exhausted yet");
                assert!((EPHEMERAL_BASE..=u16::MAX).contains(&port));
                assert!(used.insert(port), "duplicate ephemeral port {port}");
            }
        }
    }
}
