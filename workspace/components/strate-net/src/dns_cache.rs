//! Bounded TTL cache for resolved hostnames.
//!
//! Generic over the cached value so it can be tested without smoltcp:
//! the silo instantiates it with `IpAddress`.
//!
//! The DNS socket does not expose record TTLs, so entries get a fixed
//! lifetime from the caller. When the cache is full, expired entries are
//! dropped first, then the entry closest to expiry, which keeps the cache
//! bounded no matter how many distinct names are queried.

use alloc::{
    collections::BTreeMap,
    string::{String, ToString},
};

struct Entry<V> {
    value: V,
    expires_ns: u64,
}

pub struct DnsCache<V> {
    entries: BTreeMap<(String, bool), Entry<V>>,
    capacity: usize,
    hits: u64,
    misses: u64,
}

impl<V: Clone> DnsCache<V> {
    pub fn new(capacity: usize) -> Self {
        Self {
            entries: BTreeMap::new(),
            capacity,
            hits: 0,
            misses: 0,
        }
    }

    /// Look up `name` for an address family, dropping the entry if stale.
    pub fn get(&mut self, name: &str, v6: bool, now_ns: u64) -> Option<V> {
        let key = (name.to_string(), v6);
        match self.entries.get(&key) {
            Some(entry) if entry.expires_ns > now_ns => {
                self.hits += 1;
                Some(entry.value.clone())
            }
            Some(_) => {
                self.entries.remove(&key);
                self.misses += 1;
                None
            }
            None => {
                self.misses += 1;
                None
            }
        }
    }

    /// Insert or refresh an entry, evicting if the cache is full.
    pub fn put(&mut self, name: &str, v6: bool, value: V, expires_ns: u64) {
        if self.capacity == 0 {
            return;
        }
        if self.entries.len() >= self.capacity {
            // Drop the entry expiring soonest: stale entries always lose
            // against live ones, and the cache stays bounded.
            let victim = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.expires_ns)
                .map(|(key, _)| key.clone());
            if let Some(key) = victim {
                self.entries.remove(&key);
            }
        }
        self.entries
            .insert((name.to_string(), v6), Entry { value, expires_ns });
    }

    /// Drop every entry that expired at or before `now_ns`.
    pub fn prune(&mut self, now_ns: u64) {
        self.entries.retain(|_, entry| entry.expires_ns > now_ns);
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn hits(&self) -> u64 {
        self.hits
    }

    pub fn misses(&self) -> u64 {
        self.misses
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hit_and_miss_are_counted() {
        let mut cache = DnsCache::new(4);
        assert_eq!(cache.get("example.org", false, 0), None);
        cache.put("example.org", false, 42, 100);
        assert_eq!(cache.get("example.org", false, 50), Some(42));
        assert_eq!(cache.hits(), 1);
        assert_eq!(cache.misses(), 1);
    }

    #[test]
    fn entries_expire() {
        let mut cache = DnsCache::new(4);
        cache.put("a", false, 1, 100);
        assert_eq!(cache.get("a", false, 99), Some(1));
        assert_eq!(cache.get("a", false, 100), None);
        assert_eq!(cache.len(), 0);
    }

    #[test]
    fn address_families_are_distinct() {
        let mut cache = DnsCache::new(4);
        cache.put("a", false, 4, 100);
        cache.put("a", true, 6, 100);
        assert_eq!(cache.get("a", false, 0), Some(4));
        assert_eq!(cache.get("a", true, 0), Some(6));
        assert_eq!(cache.len(), 2);
    }

    #[test]
    fn capacity_is_enforced_by_evicting_the_soonest_expiry() {
        let mut cache = DnsCache::new(2);
        cache.put("a", false, 1, 100);
        cache.put("b", false, 2, 300);
        cache.put("c", false, 3, 200);
        assert_eq!(cache.len(), 2);
        // "a" expires first, so it is the one evicted.
        assert_eq!(cache.get("a", false, 0), None);
        assert_eq!(cache.get("b", false, 0), Some(2));
        assert_eq!(cache.get("c", false, 0), Some(3));
    }

    #[test]
    fn expired_entries_are_reused_before_live_ones() {
        let mut cache = DnsCache::new(2);
        cache.put("old", false, 1, 100);
        cache.put("live", false, 2, 1000);
        cache.put("new", false, 3, 500);
        assert_eq!(cache.get("live", false, 0), Some(2));
        assert_eq!(cache.get("new", false, 0), Some(3));
        assert_eq!(cache.get("old", false, 0), None);
    }

    #[test]
    fn zero_capacity_stores_nothing() {
        let mut cache = DnsCache::new(0);
        cache.put("a", false, 1, 100);
        assert_eq!(cache.len(), 0);
        assert_eq!(cache.get("a", false, 0), None);
    }

    #[test]
    fn fuzz_matches_the_eviction_model_and_stays_bounded() {
        let mut rng = crate::fuzz::Rng::new(0xd15);
        let names = ["a", "b", "c", "d", "e"];
        for _ in 0..200 {
            let capacity = rng.below(6);
            let mut cache = DnsCache::<u32>::new(capacity);
            // Exact model of the documented policy: TTL map with the same
            // key order, evicting the soonest expiry on insert.
            let mut model: BTreeMap<(String, bool), (u32, u64)> = BTreeMap::new();
            let mut gets = 0u64;

            for _ in 0..300 {
                let name = names[rng.below(names.len())];
                let v6 = rng.below(2) == 1;
                let key = (name.to_string(), v6);
                match rng.below(4) {
                    0 => {
                        let value = rng.next_u64() as u32;
                        let expires = rng.next_u64() % 1000;
                        cache.put(name, v6, value, expires);
                        if capacity == 0 {
                            continue;
                        }
                        if model.len() >= capacity {
                            if let Some(victim) = model
                                .iter()
                                .min_by_key(|(_, entry)| entry.1)
                                .map(|(key, _)| key.clone())
                            {
                                model.remove(&victim);
                            }
                        }
                        model.insert(key, (value, expires));
                    }
                    1 => {
                        let now = rng.next_u64() % 1000;
                        let got = cache.get(name, v6, now);
                        gets += 1;
                        match model.get(&key) {
                            Some(&(value, expires)) if expires > now => {
                                assert_eq!(got, Some(value), "{key:?} at {now}")
                            }
                            Some(_) => {
                                assert_eq!(got, None, "{key:?} at {now}");
                                model.remove(&key);
                            }
                            None => assert_eq!(got, None, "{key:?} at {now}"),
                        }
                    }
                    2 => {
                        let now = rng.next_u64() % 1000;
                        cache.prune(now);
                        model.retain(|_, (_, expires)| *expires > now);
                    }
                    _ => {}
                }
                assert!(cache.len() <= capacity);
                assert_eq!(cache.len(), model.len());
            }
            assert_eq!(cache.hits() + cache.misses(), gets);
        }
    }
}
