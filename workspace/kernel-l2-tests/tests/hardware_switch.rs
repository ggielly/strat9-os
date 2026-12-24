//! Host tests for the software L2 switch (verbatim kernel module).
#![allow(dead_code)]
extern crate alloc;

pub mod sync {
    pub use kernel_l2_tests::sync::SpinLock;
}

#[path = "../../kernel/src/hardware/nic/switch.rs"]
mod switch;

use alloc::sync::Arc;
use switch::{PortId, PortSet, PortSink, TokenBucket};

struct Sink {
    frames: std::sync::Mutex<Vec<Vec<u8>>>,
}

impl Sink {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            frames: std::sync::Mutex::new(Vec::new()),
        })
    }
    fn count(&self) -> usize {
        self.frames.lock().unwrap().len()
    }
}

impl PortSink for Sink {
    fn input(&self, frame: &[u8]) {
        self.frames.lock().unwrap().push(frame.to_vec());
    }
}

fn frame(dst: [u8; 6], src: [u8; 6]) -> [u8; 14] {
    let mut f = [0u8; 14];
    f[0..6].copy_from_slice(&dst);
    f[6..12].copy_from_slice(&src);
    f[12..14].copy_from_slice(&[0x08, 0x00]);
    f
}

#[test]
fn rejects_unknown_or_cross_portset_sources() {
    let set = PortSet::new(0);
    let s0 = Sink::new();
    set.add_port([0x02, 0, 0, 0, 0, 1], 0, s0.clone());
    let f = frame([0x02, 0, 0, 0, 0, 1], [0x02, 0, 0, 0, 0, 2]);
    assert!(!set.input(PortId::new(9, 0), &f, 1));
    assert!(!set.input(PortId::new(0, 5), &f, 1));
    assert_eq!(s0.count(), 0);
    assert_eq!(set.fdb.lock().len(), 0);
}

#[test]
fn learns_valid_sources_and_ignores_multicast_sources() {
    let set = PortSet::new(0);
    let s0 = Sink::new();
    let s1 = Sink::new();
    let p0 = set.add_port([0x02, 0, 0, 0, 0, 1], 0, s0);
    let _p1 = set.add_port([0x02, 0, 0, 0, 0, 2], 0, s1.clone());
    let f = frame([0x02, 0, 0, 0, 0, 2], [0x02, 0, 0, 0, 0, 1]);
    assert!(set.input(p0, &f, 1));
    assert_eq!(s1.count(), 1);
    assert_eq!(set.fdb.lock().len(), 1);

    // Multicast source must not be learned, while broadcast still floods.
    let m = frame([0xff; 6], [0x01, 0, 0, 0, 0, 9]);
    assert!(set.input(p0, &m, 2));
    assert_eq!(set.fdb.lock().len(), 1);
    assert_eq!(s1.count(), 2);
}

#[test]
fn remove_port_is_scoped_to_its_portset() {
    let set = PortSet::new(0);
    let sink = Sink::new();
    let id = set.add_port([0x02, 0, 0, 0, 0, 1], 0, sink);
    set.remove_port(PortId::new(7, 0));
    assert!(set.ports.lock().get(0).and_then(|p| p.as_ref()).is_some());
    set.remove_port(id);
    assert!(set.ports.lock().get(0).and_then(|p| p.as_ref()).is_none());
}

#[test]
fn token_bucket_refills_and_limits() {
    let mut tb = TokenBucket::new(8_000_000, 1);
    assert!(tb.allow(1, 0));
    assert!(!tb.allow(1, 500));
    assert!(tb.allow(1, 1_500));
    // Clock going backwards must not mint tokens.
    assert!(!tb.allow(1, 1_000));
}
