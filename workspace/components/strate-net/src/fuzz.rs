//! Deterministic in-house fuzzing helpers for host tests.
//!
//! No external fuzzing dependency: a small SplitMix64 generator feeds
//! pseudo-random byte strings and path fragments into the parsers, with a
//! fixed seed so every run is reproducible.

use alloc::{string::String, vec::Vec};

/// Deterministic pseudo-random generator (SplitMix64).
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(seed)
    }

    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Uniform-ish value in `0..n` (`0` when `n == 0`).
    pub fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next_u64() as usize) % n
        }
    }

    /// Random byte string of length `0..=max_len`.
    pub fn bytes(&mut self, max_len: usize) -> Vec<u8> {
        let len = self.below(max_len + 1);
        (0..len).map(|_| self.next_u64() as u8).collect()
    }

    pub fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }
}

/// Fragments combined into random `/net` paths.
const PATH_FRAGMENTS: &[&str] = &[
    "",
    "/",
    "//",
    "tcp",
    "udp",
    "connect",
    "send",
    "bind",
    "listen",
    "listen-once",
    "accept",
    "adopt",
    "ping",
    "ping6",
    "resolve",
    "ip",
    "ip6",
    "route",
    "dns",
    "dhcp",
    "set",
    "add",
    "del",
    "default",
    "clear",
    "enable",
    "disable",
    "stats",
    "listeners",
    "connections",
    "1.2.3.4",
    "255.255.255.255",
    "256.0.0.1",
    "::1",
    "fe80::1",
    "::",
    "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
    "0",
    "1",
    "65535",
    "65536",
    "-1",
    "18446744073709551616",
    "é",
    "日本",
    " ",
    "\0",
    "a",
    "0.0.0.0",
];

/// Build a random path from [`PATH_FRAGMENTS`], slash-joined and cut to a
/// random length so both malformed and plausible paths are covered.
pub fn random_path(rng: &mut Rng) -> String {
    let mut path = String::new();
    let parts = rng.below(8);
    for i in 0..parts {
        if i > 0 {
            path.push('/');
        }
        path.push_str(rng.pick(PATH_FRAGMENTS));
    }
    let cut = rng.below(path.len() + 1);
    // Cut mid-fragment, but never inside a UTF-8 sequence.
    let mut end = cut;
    while !path.is_char_boundary(end) {
        end -= 1;
    }
    path.truncate(end);
    path
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generator_is_deterministic_and_seed_sensitive() {
        let mut a = Rng::new(7);
        let mut b = Rng::new(7);
        let mut c = Rng::new(8);
        let a_vals: Vec<u64> = (0..8).map(|_| a.next_u64()).collect();
        let b_vals: Vec<u64> = (0..8).map(|_| b.next_u64()).collect();
        let c_vals: Vec<u64> = (0..8).map(|_| c.next_u64()).collect();
        assert_eq!(a_vals, b_vals);
        assert_ne!(a_vals, c_vals);
    }

    #[test]
    fn bytes_respect_the_length_bound() {
        let mut rng = Rng::new(3);
        for max in [0usize, 1, 7, 64] {
            for _ in 0..100 {
                assert!(rng.bytes(max).len() <= max);
            }
        }
    }

    #[test]
    fn random_paths_are_strings_of_fragments() {
        let mut rng = Rng::new(4);
        for _ in 0..1000 {
            let path = random_path(&mut rng);
            // Always valid UTF-8 by construction; just make sure slicing
            // never produced something longer than the joined fragments.
            assert!(path.len() <= 8 * 64);
        }
    }
}
