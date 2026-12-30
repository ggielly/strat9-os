//! L2: virtio split-queue core (descriptor chains, available/used rings).

extern crate alloc;

#[path = "../../kernel/src/s9vm/state.rs"]
mod state;
#[path = "../../kernel/src/s9vm/virtio.rs"]
mod virtio;

use alloc::vec::Vec;
use virtio::{
    apply_status, status, Descriptor, DeviceFeatures, FeatureError, QueueBudget, QueueError,
    QueueMemory, QueueNotify, QueueState, SplitQueue, DESCRIPTOR_SIZE, DESC_F_INDIRECT,
    DESC_F_NEXT, DESC_F_WRITE, MAX_HEADS_PER_NOTIFY, MAX_QUEUE_SIZE, VIRTIO_F_VERSION_1,
    VIRTQ_AVAIL_F_NO_INTERRUPT,
};

/// Identity-mapped guest memory backed by a byte vector.
struct Memory {
    bytes: Vec<u8>,
}

impl Memory {
    fn new(size: usize) -> Self {
        Self {
            bytes: alloc::vec![0u8; size],
        }
    }
}

impl QueueMemory for Memory {
    fn read_gpa(&mut self, gpa: u64, out: &mut [u8]) -> bool {
        let start = gpa as usize;
        let Some(slice) = self.bytes.get(start..start + out.len()) else {
            return false;
        };
        out.copy_from_slice(slice);
        true
    }

    fn write_gpa(&mut self, gpa: u64, bytes: &[u8]) -> bool {
        let start = gpa as usize;
        let Some(slice) = self.bytes.get_mut(start..start + bytes.len()) else {
            return false;
        };
        slice.copy_from_slice(bytes);
        true
    }
}

// Layout of the synthetic queue in guest memory.
const DESC_TABLE: u64 = 0x1000;
const AVAIL_RING: u64 = 0x2000;
const USED_RING: u64 = 0x3000;
const BUFFERS: u64 = 0x4000;
const QUEUE_SIZE: u16 = 8;
const MEMORY_SIZE: usize = 0x8000;

fn queue() -> SplitQueue {
    SplitQueue::new(QUEUE_SIZE, DESC_TABLE, AVAIL_RING, USED_RING).expect("valid queue")
}

fn memory() -> Memory {
    Memory::new(MEMORY_SIZE)
}

fn write_descriptor(memory: &mut Memory, index: u16, descriptor: Descriptor) {
    let gpa = DESC_TABLE + u64::from(index) * DESCRIPTOR_SIZE;
    memory.write_gpa(gpa, &descriptor.encode());
}

fn publish_available(memory: &mut Memory, index: u16) {
    // Producer index is the count of published buffers.
    memory.write_u16(AVAIL_RING + 2, index);
}

#[test]
fn queue_rejects_invalid_sizes() {
    assert_eq!(
        SplitQueue::new(0, DESC_TABLE, AVAIL_RING, USED_RING),
        Err(QueueError::BadSize)
    );
    assert_eq!(
        SplitQueue::new(3, DESC_TABLE, AVAIL_RING, USED_RING),
        Err(QueueError::BadSize)
    );
    assert_eq!(
        SplitQueue::new(MAX_QUEUE_SIZE - 1, DESC_TABLE, AVAIL_RING, USED_RING),
        Err(QueueError::BadSize)
    );
}

#[test]
fn queue_rejects_misaligned_tables() {
    assert_eq!(
        SplitQueue::new(QUEUE_SIZE, DESC_TABLE + 1, AVAIL_RING, USED_RING),
        Err(QueueError::BadAddress)
    );
    assert_eq!(
        SplitQueue::new(QUEUE_SIZE, DESC_TABLE, AVAIL_RING + 1, USED_RING),
        Err(QueueError::BadAddress)
    );
    assert_eq!(
        SplitQueue::new(QUEUE_SIZE, DESC_TABLE, AVAIL_RING, USED_RING + 2),
        Err(QueueError::BadAddress)
    );
}

#[test]
fn queue_accepts_a_maximum_size_queue() {
    assert!(SplitQueue::new(MAX_QUEUE_SIZE, DESC_TABLE, AVAIL_RING, USED_RING).is_ok());
}

#[test]
fn descriptor_encoding_round_trips() {
    let descriptor = Descriptor {
        addr: 0x1234_5678_9ABC,
        len: 0x0FFF_0000,
        flags: DESC_F_NEXT | DESC_F_WRITE,
        next: 0x1234,
    };
    assert_eq!(Descriptor::decode(&descriptor.encode()), descriptor);
}

#[test]
fn descriptor_flags_are_decoded() {
    let descriptor = Descriptor {
        addr: 0,
        len: 0,
        flags: DESC_F_WRITE | DESC_F_INDIRECT,
        next: 0,
    };
    assert!(descriptor.writable());
    assert!(descriptor.indirect());
    assert!(!descriptor.has_next());
}

#[test]
fn pop_available_returns_none_on_an_empty_ring() {
    let mut memory = memory();
    let mut queue = queue();
    assert_eq!(queue.pop_available(&mut memory), Ok(None));
}

#[test]
fn pop_available_returns_published_heads() {
    let mut memory = memory();
    let mut queue = queue();
    memory.write_u16(AVAIL_RING + 4, 5); // ring[0] = descriptor 5
    publish_available(&mut memory, 1);
    assert_eq!(queue.pop_available(&mut memory), Ok(Some(5)));
    assert_eq!(queue.pop_available(&mut memory), Ok(None));
}

#[test]
fn pop_available_rejects_an_out_of_range_head() {
    let mut memory = memory();
    let mut queue = queue();
    memory.write_u16(AVAIL_RING + 4, QUEUE_SIZE);
    publish_available(&mut memory, 1);
    assert_eq!(
        queue.pop_available(&mut memory),
        Err(QueueError::BadDescriptor)
    );
}

#[test]
fn available_ring_wraps_around() {
    let mut memory = memory();
    let mut queue = queue();
    // Publish more buffers than the queue size: the slot index must wrap.
    for round in 0..(QUEUE_SIZE * 2 + 1) {
        let slot = u64::from(round % QUEUE_SIZE);
        memory.write_u16(AVAIL_RING + 4 + slot * 2, round % QUEUE_SIZE);
        publish_available(&mut memory, round.wrapping_add(1));
        assert_eq!(
            queue.pop_available(&mut memory),
            Ok(Some(round % QUEUE_SIZE)),
            "round {round}"
        );
    }
}

#[test]
fn chain_walks_next_descriptors() {
    let mut memory = memory();
    let queue = queue();
    write_descriptor(
        &mut memory,
        0,
        Descriptor {
            addr: BUFFERS,
            len: 16,
            flags: DESC_F_NEXT,
            next: 1,
        },
    );
    write_descriptor(
        &mut memory,
        1,
        Descriptor {
            addr: BUFFERS + 16,
            len: 32,
            flags: DESC_F_WRITE,
            next: 0,
        },
    );
    let chain = queue.chain(&mut memory, 0).expect("valid chain");
    assert_eq!(chain.len(), 2);
    assert_eq!(chain[0].len, 16);
    assert_eq!(chain[1].len, 32);
    assert!(chain[1].writable());
}

#[test]
fn chain_rejects_an_out_of_range_head() {
    let mut memory = memory();
    let queue = queue();
    assert_eq!(
        queue.chain(&mut memory, QUEUE_SIZE),
        Err(QueueError::BadDescriptor)
    );
}

#[test]
fn chain_rejects_a_loop() {
    let mut memory = memory();
    let queue = queue();
    write_descriptor(
        &mut memory,
        0,
        Descriptor {
            addr: BUFFERS,
            len: 8,
            flags: DESC_F_NEXT,
            next: 1,
        },
    );
    write_descriptor(
        &mut memory,
        1,
        Descriptor {
            addr: BUFFERS,
            len: 8,
            flags: DESC_F_NEXT,
            next: 0,
        },
    );
    assert_eq!(queue.chain(&mut memory, 0), Err(QueueError::BadChain));
}

#[test]
fn chain_expands_an_indirect_table() {
    let mut memory = memory();
    let queue = queue();
    write_descriptor(
        &mut memory,
        0,
        Descriptor {
            addr: BUFFERS,
            len: DESCRIPTOR_SIZE as u32 * 2,
            flags: DESC_F_INDIRECT,
            next: 0,
        },
    );
    // Indirect table at BUFFERS: two entries, first continues to the second.
    memory.write_gpa(
        BUFFERS,
        &Descriptor {
            addr: BUFFERS + 64,
            len: 4,
            flags: DESC_F_NEXT,
            next: 1,
        }
        .encode(),
    );
    memory.write_gpa(
        BUFFERS + DESCRIPTOR_SIZE,
        &Descriptor {
            addr: BUFFERS + 68,
            len: 8,
            flags: DESC_F_WRITE,
            next: 0,
        }
        .encode(),
    );
    let chain = queue.chain(&mut memory, 0).expect("valid chain");
    assert_eq!(chain.len(), 2);
    assert_eq!(chain[0].len, 4);
    assert_eq!(chain[1].len, 8);
}

#[test]
fn chain_rejects_an_indirect_table_of_wrong_length() {
    let mut memory = memory();
    let queue = queue();
    write_descriptor(
        &mut memory,
        0,
        Descriptor {
            addr: BUFFERS,
            len: 7, // not a multiple of the descriptor size
            flags: DESC_F_INDIRECT,
            next: 0,
        },
    );
    assert_eq!(queue.chain(&mut memory, 0), Err(QueueError::BadChain));
}

#[test]
fn chain_rejects_nested_indirect_tables() {
    let mut memory = memory();
    let queue = queue();
    write_descriptor(
        &mut memory,
        0,
        Descriptor {
            addr: BUFFERS,
            len: DESCRIPTOR_SIZE as u32,
            flags: DESC_F_INDIRECT,
            next: 0,
        },
    );
    memory.write_gpa(
        BUFFERS,
        &Descriptor {
            addr: BUFFERS + 128,
            len: DESCRIPTOR_SIZE as u32,
            flags: DESC_F_INDIRECT,
            next: 0,
        }
        .encode(),
    );
    assert_eq!(queue.chain(&mut memory, 0), Err(QueueError::BadChain));
}

#[test]
fn chain_reports_missing_memory() {
    let mut memory = memory();
    // Descriptor table index within the table but beyond the memory vector.
    let far = SplitQueue::new(
        QUEUE_SIZE,
        MEMORY_SIZE as u64, // aligned, but outside the vector
        AVAIL_RING,
        USED_RING,
    )
    .expect("valid layout");
    assert_eq!(far.chain(&mut memory, 0), Err(QueueError::Memory));
}

#[test]
fn push_used_publishes_the_completion() {
    let mut memory = memory();
    let mut queue = queue();
    queue.push_used(&mut memory, 3, 42).expect("published");
    assert_eq!(memory.read_u32(USED_RING + 4), Some(3));
    assert_eq!(memory.read_u32(USED_RING + 8), Some(42));
    assert_eq!(memory.read_u16(USED_RING + 2), Some(1));
}

#[test]
fn used_ring_wraps_around() {
    let mut memory = memory();
    let mut queue = queue();
    for round in 0..(u32::from(QUEUE_SIZE) + 2) {
        queue
            .push_used(&mut memory, (round % 8) as u16, round)
            .expect("published");
    }
    let last = u32::from(QUEUE_SIZE) + 1;
    let slot = u64::from(last % u32::from(QUEUE_SIZE));
    assert_eq!(memory.read_u32(USED_RING + 4 + slot * 8), Some(last % 8));
    assert_eq!(memory.read_u32(USED_RING + 4 + slot * 8 + 4), Some(last));
}

#[test]
fn push_used_rejects_an_out_of_range_head() {
    let mut memory = memory();
    let mut queue = queue();
    assert_eq!(
        queue.push_used(&mut memory, QUEUE_SIZE, 0),
        Err(QueueError::BadDescriptor)
    );
}

#[test]
fn descriptor_addresses_follow_the_table_stride() {
    let queue = queue();
    assert_eq!(queue.descriptor_gpa(0), Some(DESC_TABLE));
    assert_eq!(
        queue.descriptor_gpa(3),
        Some(DESC_TABLE + 3 * DESCRIPTOR_SIZE)
    );
    assert_eq!(queue.descriptor_gpa(QUEUE_SIZE), None);
}

// ---------------------------------------------------------------------------
// Modern feature negotiation and status state machine.
// ---------------------------------------------------------------------------

#[test]
fn features_commit_the_intersection_of_the_two_masks() {
    let version_1 = 1u64 << 32;
    let mut features = DeviceFeatures::new(version_1 | 0x24);
    assert_eq!(features.device(), version_1 | 0x24);
    assert_eq!(features.negotiated(), 0);
    features.write_driver_word(0, 0x24);
    features.write_driver_word(1, 1);
    assert_eq!(features.negotiate(), Ok(version_1 | 0x24));
    assert_eq!(features.negotiated(), version_1 | 0x24);
    assert!(features.version_1());
    assert_eq!(features.read_device_word(1), 1);
}

#[test]
fn features_reject_unsupported_bits() {
    let mut features = DeviceFeatures::new(1u64 << 32);
    features.write_driver_word(0, 1);
    features.write_driver_word(1, 1);
    assert_eq!(features.negotiate(), Err(FeatureError::Unsupported));
}

#[test]
fn features_require_version_1_for_negotiating_drivers() {
    let device = (1u64 << 32) | 0x24;
    let mut features = DeviceFeatures::new(device);
    features.write_driver_word(0, 0x24);
    assert_eq!(features.negotiate(), Err(FeatureError::Version1Required));
    // A driver that requests nothing is accepted as pre-negotiation driver.
    let mut legacy = DeviceFeatures::new(device);
    assert_eq!(legacy.negotiate(), Ok(0));
    // Adding VERSION_1 makes the same request valid.
    features.write_driver_word(1, 1);
    assert_eq!(features.negotiate(), Ok(device));
}

#[test]
fn queue_state_checks_size_alignment_and_readiness() {
    let mut state = QueueState::default();
    assert!(!state.is_ready());
    assert_eq!(state.validate(), Err(QueueError::BadSize));
    assert_eq!(state.split(), Err(QueueError::NotReady));
    assert_eq!(state.set_num(0), Err(QueueError::BadSize));
    assert_eq!(state.set_num(3), Err(QueueError::BadSize));
    assert_eq!(state.set_num(MAX_QUEUE_SIZE + 1), Err(QueueError::BadSize));
    state.set_num(8).expect("power-of-two size");
    state.desc = DESC_TABLE + 1;
    state.avail = AVAIL_RING;
    state.used = USED_RING;
    assert_eq!(state.validate(), Err(QueueError::BadAddress));
    state.desc = DESC_TABLE;
    state.avail = AVAIL_RING + 1;
    assert_eq!(state.validate(), Err(QueueError::BadAddress));
    state.avail = AVAIL_RING;
    state.used = USED_RING + 2;
    assert_eq!(state.validate(), Err(QueueError::BadAddress));
    state.used = USED_RING;
    state.validate().expect("aligned tables");
    state.ready = true;
    let queue = state.split().expect("ready queue");
    assert_eq!(queue.size(), 8);
}

#[test]
fn queue_notify_rejects_out_of_range_queues() {
    assert_eq!(QueueNotify::new(0, 2).map(QueueNotify::index), Ok(0));
    assert_eq!(QueueNotify::new(1, 2).map(QueueNotify::index), Ok(1));
    assert_eq!(QueueNotify::new(2, 2), Err(QueueError::BadQueue));
    assert!(QueueNotify::new(1, 2).expect("valid").is(1));
}

#[test]
fn available_ring_reports_interrupt_suppression() {
    let mut memory = memory();
    let mut queue = queue();
    assert_eq!(queue.no_interrupt_requested(&mut memory), Ok(false));
    memory.write_u16(AVAIL_RING, VIRTQ_AVAIL_F_NO_INTERRUPT);
    assert_eq!(queue.no_interrupt_requested(&mut memory), Ok(true));
    memory.write_u16(AVAIL_RING, 0);
    assert_eq!(queue.no_interrupt_requested(&mut memory), Ok(false));
}

#[test]
fn status_state_machine_rejects_invalid_transitions() {
    let device = (u64::from(VIRTIO_F_VERSION_1) << 32) | 0x24;
    let mut features = DeviceFeatures::new(device);
    // Unknown status bit.
    let failed = apply_status(0, 0x100, &mut features);
    assert_ne!(failed & status::FAILED, 0);
    // DRIVER_OK without FEATURES_OK.
    let failed = apply_status(
        0,
        status::ACKNOWLEDGE | status::DRIVER | status::DRIVER_OK,
        &mut features,
    );
    assert_ne!(failed & status::FAILED, 0);
    // Missing VERSION_1 while requesting a feature.
    features.write_driver_word(0, 0x24);
    let failed = apply_status(0, status::ACKNOWLEDGE | status::FEATURES_OK, &mut features);
    assert_ne!(failed & status::FAILED, 0);
    // Valid sequence.
    features.write_driver_word(1, 1);
    let ok = apply_status(
        0,
        status::ACKNOWLEDGE | status::DRIVER | status::FEATURES_OK | status::DRIVER_OK,
        &mut features,
    );
    assert_eq!(ok, 0x0F);
    assert_eq!(ok & status::FAILED, 0);
    assert!(features.negotiated() != 0);
}

#[test]
fn chain_rejects_guest_length_before_allocating_it() {
    let mut memory = memory();
    let queue = queue();
    write_descriptor(
        &mut memory,
        0,
        Descriptor {
            addr: BUFFERS,
            len: u32::MAX,
            flags: 0,
            next: 0,
        },
    );
    assert_eq!(queue.chain(&mut memory, 0), Err(QueueError::BadChain));
}

#[test]
fn chain_rejects_an_invalid_gpa_before_allocating_it() {
    let mut memory = memory();
    let queue = queue();
    write_descriptor(
        &mut memory,
        0,
        Descriptor {
            addr: u64::MAX - 4,
            len: 16,
            flags: 0,
            next: 0,
        },
    );
    assert_eq!(queue.chain(&mut memory, 0), Err(QueueError::Memory));
}

#[test]
fn chain_budget_is_shared_across_heads() {
    let mut memory = memory();
    let queue = queue();
    write_descriptor(
        &mut memory,
        0,
        Descriptor {
            addr: BUFFERS,
            len: 0,
            flags: 0,
            next: 0,
        },
    );
    let mut budget = QueueBudget::new();
    for _ in 0..MAX_HEADS_PER_NOTIFY {
        assert!(queue.chain_budgeted(&mut memory, 0, &mut budget).is_ok());
    }
    assert_eq!(
        queue.chain_budgeted(&mut memory, 0, &mut budget),
        Err(QueueError::BadChain)
    );
}

#[test]
fn push_used_validates_the_whole_used_entry_before_writing() {
    let mut memory = memory();
    let mut queue = SplitQueue::new(QUEUE_SIZE, DESC_TABLE, AVAIL_RING, MEMORY_SIZE as u64 - 4)
        .expect("aligned used address");
    memory.write_u16(MEMORY_SIZE as u64 - 2, 0xAAAA);
    assert_eq!(queue.push_used(&mut memory, 0, 1), Err(QueueError::Memory));
    assert_eq!(memory.read_u16(MEMORY_SIZE as u64 - 2), Some(0xAAAA));
}

#[test]
fn device_features_state_checks_negotiated_invariants() {
    let v1 = 1u64 << 32;
    assert!(DeviceFeatures::from_parts(v1 | 3, v1 | 3, v1 | 3).is_ok());
    assert!(DeviceFeatures::from_parts(v1 | 3, v1 | 1, v1 | 1).is_ok());
    assert_eq!(
        DeviceFeatures::from_parts(v1 | 3, v1 | 1, v1 | 2),
        Err(state::StateError::InvalidValue)
    );
    assert!(DeviceFeatures::from_parts(v1 | 3, v1 | 7, v1 | 3).is_ok());
    assert_eq!(
        DeviceFeatures::from_parts(v1 | 3, v1 | 3, v1 | 2),
        Err(state::StateError::InvalidValue)
    );
    assert_eq!(
        DeviceFeatures::from_parts(v1 | 3, v1 | 3, 3),
        Err(state::StateError::InvalidValue)
    );
    assert_eq!(
        DeviceFeatures::from_parts(v1 | 3, 3, 3),
        Err(state::StateError::InvalidValue)
    );
    assert_eq!(
        DeviceFeatures::from_parts(1u64 << 32 | 1, 1u64 << 32 | 1, 1u64 << 32),
        Err(state::StateError::InvalidValue)
    );
    assert!(DeviceFeatures::from_parts(1u64 << 32 | 1, 1u64 << 32 | 1, 1u64 << 32 | 1).is_ok());
    let mut io = state::StateIo::writer(24);
    let features =
        DeviceFeatures::from_parts(1u64 << 32 | 0x20, 1u64 << 32 | 0x20, 1u64 << 32 | 0x20)
            .expect("valid");
    features.write_state(&mut io).unwrap();
    let bytes = io.finish();
    let mut reader = state::StateIo::reader(&bytes);
    let decoded = DeviceFeatures::read_state(&mut reader, 1u64 << 32 | 0x20).unwrap();
    assert_eq!(decoded, features);
    assert_eq!(
        DeviceFeatures::read_state(&mut state::StateIo::reader(&bytes), 0),
        Err(state::StateError::InvalidValue)
    );
}

fn encoded_queue(
    num: u16,
    desc: u64,
    avail: u64,
    used: u64,
    ready: bool,
) -> Vec<u8> {
    let mut io = state::StateIo::writer(32);
    io.write_u16(num).unwrap();
    io.write_u64(desc).unwrap();
    io.write_u64(avail).unwrap();
    io.write_u64(used).unwrap();
    io.write_bool(ready).unwrap();
    io.finish()
}

#[test]
fn queue_state_decoder_rejects_forged_configurations() {
    let good = encoded_queue(8, 0x1000, 0x2000, 0x3000, true);
    let mut io = state::StateIo::reader(&good);
    let queue = virtio::read_queue_state(&mut io, 256).expect("valid queue");
    assert_eq!(queue.num, 8);
    assert!(queue.ready);

    let bad_size = encoded_queue(3, 0x1000, 0x2000, 0x3000, false);
    assert_eq!(
        virtio::read_queue_state(&mut state::StateIo::reader(&bad_size), 256),
        Err(state::StateError::InvalidValue)
    );
    let zero_ready = encoded_queue(0, 0, 0, 0, true);
    assert_eq!(
        virtio::read_queue_state(&mut state::StateIo::reader(&zero_ready), 256),
        Err(state::StateError::InvalidValue)
    );
    let too_big = encoded_queue(512, 0x1000, 0x2000, 0x3000, false);
    assert_eq!(
        virtio::read_queue_state(&mut state::StateIo::reader(&too_big), 256),
        Err(state::StateError::InvalidValue)
    );
    let unaligned = encoded_queue(8, 0x1001, 0x2000, 0x3000, true);
    assert_eq!(
        virtio::read_queue_state(&mut state::StateIo::reader(&unaligned), 256),
        Err(state::StateError::InvalidValue)
    );
    let unconfigured = encoded_queue(0, 0, 0, 0, false);
    assert!(
        virtio::read_queue_state(&mut state::StateIo::reader(&unconfigured), 256).is_ok()
    );
}

fn encoded_split(
    present: bool,
    size: u16,
    desc: u64,
    avail: u64,
    used: u64,
    last_avail: u16,
    last_used: u16,
) -> Vec<u8> {
    let mut io = state::StateIo::writer(48);
    io.write_bool(present).unwrap();
    if present {
        io.write_u16(size).unwrap();
        io.write_u64(desc).unwrap();
        io.write_u64(avail).unwrap();
        io.write_u64(used).unwrap();
        io.write_u16(last_avail).unwrap();
        io.write_u16(last_used).unwrap();
    }
    io.finish()
}

#[test]
fn split_queue_decoder_validates_geometry_and_roundtrips() {
    let good = encoded_split(true, 8, 0x1000, 0x2000, 0x3000, 0x1234, 0xFFFF);
    let queue = virtio::read_split_queue(&mut state::StateIo::reader(&good), 256)
        .expect("valid split queue")
        .expect("present");
    assert_eq!(queue.size(), 8);
    assert_eq!(queue.last_avail(), 0x1234);
    assert_eq!(queue.last_used(), 0xFFFF);
    let mut io = state::StateIo::writer(48);
    virtio::write_split_queue(&mut io, &Some(queue)).unwrap();
    assert_eq!(io.finish(), good);
    let absent = encoded_split(false, 0, 0, 0, 0, 0, 0);
    assert_eq!(
        virtio::read_split_queue(&mut state::StateIo::reader(&absent), 256),
        Ok(None)
    );

    let bad_size = encoded_split(true, 6, 0x1000, 0x2000, 0x3000, 0, 0);
    assert_eq!(
        virtio::read_split_queue(&mut state::StateIo::reader(&bad_size), 256),
        Err(state::StateError::InvalidValue)
    );
    let too_big = encoded_split(true, 512, 0x1000, 0x2000, 0x3000, 0, 0);
    assert_eq!(
        virtio::read_split_queue(&mut state::StateIo::reader(&too_big), 256),
        Err(state::StateError::InvalidValue)
    );
    let bad_align = encoded_split(true, 8, 0x1008, 0x2000, 0x3000, 0, 0);
    assert_eq!(
        virtio::read_split_queue(&mut state::StateIo::reader(&bad_align), 256),
        Err(state::StateError::InvalidValue)
    );
    let overlap = encoded_split(true, 8, 0x1000, 0x2000, 0x2000, 0, 0);
    assert_eq!(
        virtio::read_split_queue(&mut state::StateIo::reader(&overlap), 256),
        Err(state::StateError::InvalidValue)
    );
    let overlap_desc = encoded_split(true, 8, 0x1000, 0x1000, 0x3000, 0, 0);
    assert_eq!(
        virtio::read_split_queue(&mut state::StateIo::reader(&overlap_desc), 256),
        Err(state::StateError::InvalidValue)
    );
    let overflow = encoded_split(true, 8, u64::MAX - 16, 0x2000, 0x3000, 0, 0);
    assert_eq!(
        virtio::read_split_queue(&mut state::StateIo::reader(&overflow), 256),
        Err(state::StateError::InvalidValue)
    );
    assert_eq!(
        SplitQueue::from_state(8, 0x1000, 0x2000, 0x2000, 0, 0),
        Err(QueueError::BadAddress)
    );
}

#[test]
fn gpa_range_valid_accepts_a_range_ending_on_a_page_boundary() {
    let mut memory = memory();
    // Range ends exactly at the end of guest memory: no byte past the end is
    // accessed or probed.
    assert!(memory.gpa_range_valid(MEMORY_SIZE as u64 - 16, 16));
    assert!(!memory.gpa_range_valid(MEMORY_SIZE as u64 - 16, 17));
    // Same across internal pages, refusing a range that leaves guest memory.
    let last_page = MEMORY_SIZE as u64 - 0x1000;
    assert!(memory.gpa_range_valid(last_page, 0x1000));
    assert!(!memory.gpa_range_valid(last_page, 0x1001));
}

#[test]
fn split_queue_cursors_roundtrip_and_reject_incoherent_values() {
    let mut queue = SplitQueue::new(8, 0x1000, 0x2000, 0x3000).expect("aligned queue");
    assert_eq!(queue.cursors(), (0, 0));
    assert!(queue.set_cursors(5, 2));
    assert_eq!(queue.cursors(), (5, 2));
    // Wrapping indexes stay coherent while at most `size` entries are in flight.
    assert!(queue.set_cursors(1, 0xFFFF));
    assert_eq!(queue.cursors(), (1, 0xFFFF));
    // last_used ahead of last_avail by more than the queue size is rejected
    // without changing the stored cursors.
    assert!(!queue.set_cursors(0, 1));
    assert_eq!(queue.cursors(), (1, 0xFFFF));
    assert!(queue.set_cursors(0, 0xFFFF));
    assert_eq!(queue.cursors(), (0, 0xFFFF));
    assert!(!queue.set_cursors(0, 4));
    assert_eq!(queue.cursors(), (0, 0xFFFF));
}
