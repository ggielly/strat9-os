//! L2: complete versioned state of the six virtio device models.

extern crate alloc;

#[path = "../../kernel/src/s9vm/state.rs"]
mod state;
#[path = "../../kernel/src/s9vm/virtio.rs"]
mod virtio;
#[path = "../../kernel/src/s9vm/virtio_balloon.rs"]
mod virtio_balloon;
#[path = "../../kernel/src/s9vm/virtio_blk.rs"]
mod virtio_blk;
#[path = "../../kernel/src/s9vm/virtio_console.rs"]
mod virtio_console;
#[path = "../../kernel/src/s9vm/virtio_net.rs"]
mod virtio_net;
#[path = "../../kernel/src/s9vm/virtio_rng.rs"]
mod virtio_rng;
#[path = "../../kernel/src/s9vm/virtio_vsock.rs"]
mod virtio_vsock;

use alloc::vec;
use alloc::vec::Vec;
use virtio::{Descriptor, DESC_F_NEXT, DESC_F_WRITE, QueueMemory};
use virtio_balloon::VirtioBalloon;
use virtio_blk::{status as blk_status, request, request_status, VirtioBlk, SECTOR_SIZE};
use virtio_console::VirtioConsole;
use virtio_net::VirtioNet;
use virtio_rng::VirtioRng;
use virtio_vsock::{VirtioVsock, VsockPacket, ECHO_PORT, GUEST_CID, HOST_CID, OP_RW, TYPE_STREAM};

struct Memory {
    bytes: Vec<u8>,
}

impl Memory {
    fn new() -> Self {
        Self {
            bytes: vec![0u8; 0x40_000],
        }
    }

    fn write(&mut self, gpa: u64, bytes: &[u8]) {
        self.write_gpa(gpa, bytes);
    }

    fn write_u16(&mut self, gpa: u64, value: u16) {
        self.write(gpa, &value.to_le_bytes());
    }

    fn read_u16(&self, gpa: u64) -> u16 {
        let start = gpa as usize;
        u16::from_le_bytes(self.bytes[start..start + 2].try_into().unwrap())
    }

    fn read_u32(&self, gpa: u64) -> u32 {
        let start = gpa as usize;
        u32::from_le_bytes(self.bytes[start..start + 4].try_into().unwrap())
    }

    fn bytes_at(&self, gpa: u64, len: usize) -> &[u8] {
        let start = gpa as usize;
        &self.bytes[start..start + len]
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

const Q0_DESC: u64 = 0x1000;
const Q0_AVAIL: u64 = 0x2000;
const Q0_USED: u64 = 0x3000;
const Q1_DESC: u64 = 0x5000;
const Q1_AVAIL: u64 = 0x6000;
const Q1_USED: u64 = 0x7000;
const BUF0: u64 = 0x8000;
const BUF1: u64 = 0x9000;
const BUF2: u64 = 0xA000;
const QUEUE_SIZE: u16 = 8;

fn put_descriptor(memory: &mut Memory, base: u64, index: u16, descriptor: Descriptor) {
    memory.write(
        base + u64::from(index) * 16,
        &descriptor.encode(),
    );
}

fn publish(memory: &mut Memory, avail: u64, index: u16, head: u16) {
    memory.write(avail + 4 + u64::from(index - 1) * 2, &head.to_le_bytes());
    memory.write_u16(avail + 2, index);
}

fn configure_queue<W: FnMut(u32, u32)>(
    write: &mut W,
    select: u32,
    num: u32,
    desc: u64,
    avail: u64,
    used: u64,
) {
    write(0x030, select);
    write(0x038, num);
    write(0x080, desc as u32);
    write(0x084, (desc >> 32) as u32);
    write(0x090, avail as u32);
    write(0x094, (avail >> 32) as u32);
    write(0x0A0, used as u32);
    write(0x0A4, (used >> 32) as u32);
    write(0x044, 1);
}

fn enable_modern_features<W: FnMut(u32, u32)>(write: &mut W, low: u32) {
    write(0x024, 1);
    write(0x020, 1);
    write(0x024, 0);
    if low != 0 {
        write(0x020, low);
    }
}

fn blk_source() -> (VirtioBlk, Vec<u8>) {
    let mut memory = Memory::new();
    let mut blk = VirtioBlk::new(16 * SECTOR_SIZE);
    enable_modern_features(&mut |o, v| blk.write(o, v, &mut memory), 0);
    configure_queue(
        &mut |o, v| blk.write(o, v, &mut memory),
        0,
        u32::from(QUEUE_SIZE),
        Q0_DESC,
        Q0_AVAIL,
        Q0_USED,
    );
    let ready =
        blk_status::ACKNOWLEDGE | blk_status::DRIVER | blk_status::FEATURES_OK | blk_status::DRIVER_OK;
    blk.write(0x070, ready, &mut memory);
    let mut header = [0u8; 16];
    header[..4].copy_from_slice(&request::FLUSH.to_le_bytes());
    memory.write(BUF0, &header);
    put_descriptor(
        &mut memory,
        Q0_DESC,
        0,
        Descriptor {
            addr: BUF0,
            len: 16,
            flags: DESC_F_NEXT,
            next: 1,
        },
    );
    put_descriptor(
        &mut memory,
        Q0_DESC,
        1,
        Descriptor {
            addr: BUF1,
            len: 1,
            flags: DESC_F_WRITE,
            next: 0,
        },
    );
    publish(&mut memory, Q0_AVAIL, 1, 0);
    blk.write(0x050, 0, &mut memory);
    let bytes = blk.snapshot_state();
    (blk, bytes)
}

fn rng_source() -> (VirtioRng, Vec<u8>) {
    let mut memory = Memory::new();
    let mut rng = VirtioRng::new();
    rng.mix_seed(0x1234);
    enable_modern_features(&mut |o, v| rng.write(o, v, &mut memory), 0);
    configure_queue(
        &mut |o, v| rng.write(o, v, &mut memory),
        0,
        u32::from(QUEUE_SIZE),
        Q0_DESC,
        Q0_AVAIL,
        Q0_USED,
    );
    let ready = 1 | 2 | 8 | 4;
    rng.write(0x070, ready, &mut memory);
    put_descriptor(
        &mut memory,
        Q0_DESC,
        0,
        Descriptor {
            addr: BUF0,
            len: 32,
            flags: DESC_F_WRITE,
            next: 0,
        },
    );
    publish(&mut memory, Q0_AVAIL, 1, 0);
    rng.write(0x050, 0, &mut memory);
    let bytes = rng.snapshot_state();
    (rng, bytes)
}

fn balloon_source() -> (VirtioBalloon, Vec<u8>) {
    let mut memory = Memory::new();
    let mut balloon = VirtioBalloon::new();
    enable_modern_features(&mut |o, v| balloon.write(o, v, &mut memory), 0);
    configure_queue(
        &mut |o, v| balloon.write(o, v, &mut memory),
        0,
        u32::from(QUEUE_SIZE),
        Q0_DESC,
        Q0_AVAIL,
        Q0_USED,
    );
    configure_queue(
        &mut |o, v| balloon.write(o, v, &mut memory),
        1,
        u32::from(QUEUE_SIZE),
        Q1_DESC,
        Q1_AVAIL,
        Q1_USED,
    );
    let ready = 1 | 2 | 8 | 4;
    balloon.write(0x070, ready, &mut memory);
    let pfns = [3u32.to_le_bytes(), 7u32.to_le_bytes()].concat();
    memory.write(BUF0, &pfns);
    put_descriptor(
        &mut memory,
        Q0_DESC,
        0,
        Descriptor {
            addr: BUF0,
            len: 8,
            flags: 0,
            next: 0,
        },
    );
    publish(&mut memory, Q0_AVAIL, 1, 0);
    balloon.write(0x050, 0, &mut memory);
    let bytes = balloon.snapshot_state();
    (balloon, bytes)
}

fn console_source() -> (VirtioConsole, Vec<u8>) {
    let mut memory = Memory::new();
    let mut console = VirtioConsole::new();
    enable_modern_features(&mut |o, v| console.write(o, v, &mut memory), 0);
    configure_queue(
        &mut |o, v| console.write(o, v, &mut memory),
        0,
        u32::from(QUEUE_SIZE),
        Q0_DESC,
        Q0_AVAIL,
        Q0_USED,
    );
    configure_queue(
        &mut |o, v| console.write(o, v, &mut memory),
        1,
        u32::from(QUEUE_SIZE),
        Q1_DESC,
        Q1_AVAIL,
        Q1_USED,
    );
    let ready = 1 | 2 | 8 | 4;
    console.write(0x070, ready, &mut memory);
    console.push_input(b"in-data");
    put_descriptor(
        &mut memory,
        Q0_DESC,
        0,
        Descriptor {
            addr: BUF0,
            len: 16,
            flags: DESC_F_WRITE,
            next: 0,
        },
    );
    publish(&mut memory, Q0_AVAIL, 1, 0);
    console.write(0x050, 0, &mut memory);
    console.push_input(b"tail");
    memory.write(BUF1, b"OUT");
    put_descriptor(
        &mut memory,
        Q1_DESC,
        0,
        Descriptor {
            addr: BUF1,
            len: 3,
            flags: 0,
            next: 0,
        },
    );
    publish(&mut memory, Q1_AVAIL, 1, 0);
    console.write(0x050, 1, &mut memory);
    let bytes = console.snapshot_state();
    (console, bytes)
}

fn net_source() -> (VirtioNet, Vec<u8>) {
    let mut memory = Memory::new();
    let mut net = VirtioNet::new();
    enable_modern_features(&mut |o, v| net.write(o, v, &mut memory), 0);
    configure_queue(
        &mut |o, v| net.write(o, v, &mut memory),
        0,
        u32::from(QUEUE_SIZE),
        Q0_DESC,
        Q0_AVAIL,
        Q0_USED,
    );
    configure_queue(
        &mut |o, v| net.write(o, v, &mut memory),
        1,
        u32::from(QUEUE_SIZE),
        Q1_DESC,
        Q1_AVAIL,
        Q1_USED,
    );
    let ready = 1 | 2 | 8 | 4;
    net.write(0x070, ready, &mut memory);
    net.push_frame(b"rx-frame");
    put_descriptor(
        &mut memory,
        Q0_DESC,
        0,
        Descriptor {
            addr: BUF0,
            len: 64,
            flags: DESC_F_WRITE,
            next: 0,
        },
    );
    publish(&mut memory, Q0_AVAIL, 1, 0);
    net.write(0x050, 0, &mut memory);
    let mut packet = [0u8; 20];
    packet[10..].copy_from_slice(b"tx-payload");
    memory.write(BUF1, &packet);
    put_descriptor(
        &mut memory,
        Q1_DESC,
        0,
        Descriptor {
            addr: BUF1,
            len: 20,
            flags: 0,
            next: 0,
        },
    );
    publish(&mut memory, Q1_AVAIL, 1, 0);
    net.write(0x050, 1, &mut memory);
    net.set_link_up(false);
    let bytes = net.snapshot_state();
    (net, bytes)
}

fn vsock_source() -> (VirtioVsock, Vec<u8>) {
    let mut memory = Memory::new();
    let mut vsock = VirtioVsock::new();
    enable_modern_features(&mut |o, v| vsock.write(o, v, &mut memory), 0);
    configure_queue(
        &mut |o, v| vsock.write(o, v, &mut memory),
        0,
        u32::from(QUEUE_SIZE),
        Q0_DESC,
        Q0_AVAIL,
        Q0_USED,
    );
    configure_queue(
        &mut |o, v| vsock.write(o, v, &mut memory),
        1,
        u32::from(QUEUE_SIZE),
        Q1_DESC,
        Q1_AVAIL,
        Q1_USED,
    );
    let ready = 1 | 2 | 8 | 4;
    vsock.write(0x070, ready, &mut memory);
    let packet = VsockPacket {
        src_cid: GUEST_CID,
        dst_cid: HOST_CID,
        src_port: 0x400,
        dst_port: ECHO_PORT,
        packet_type: TYPE_STREAM,
        op: OP_RW,
        flags: 0,
        buf_alloc: 0,
        fwd_cnt: 0,
        payload: b"echo".to_vec(),
    };
    let mut encoded = [0u8; 64];
    let len = packet.encode(&mut encoded).expect("encodes");
    memory.write(BUF1, &encoded[..len]);
    put_descriptor(
        &mut memory,
        Q1_DESC,
        0,
        Descriptor {
            addr: BUF1,
            len: len as u32,
            flags: 0,
            next: 0,
        },
    );
    publish(&mut memory, Q1_AVAIL, 1, 0);
    vsock.write(0x050, 1, &mut memory);
    put_descriptor(
        &mut memory,
        Q0_DESC,
        0,
        Descriptor {
            addr: BUF0,
            len: 256,
            flags: DESC_F_WRITE,
            next: 0,
        },
    );
    publish(&mut memory, Q0_AVAIL, 1, 0);
    vsock.write(0x050, 0, &mut memory);
    put_descriptor(
        &mut memory,
        Q1_DESC,
        1,
        Descriptor {
            addr: BUF1,
            len: len as u32,
            flags: 0,
            next: 0,
        },
    );
    publish(&mut memory, Q1_AVAIL, 2, 1);
    vsock.write(0x050, 1, &mut memory);
    let bytes = vsock.snapshot_state();
    (vsock, bytes)
}

#[test]
fn all_six_devices_roundtrip_complete_state() {
    let (blk, blk_bytes) = blk_source();
    assert_eq!(blk.status() & blk_status::DRIVER_OK, blk_status::DRIVER_OK);
    assert!(blk.ready());
    assert_eq!(blk.completed(), 1);
    assert_eq!(blk.queue_ready(), true);
    let mut restored_blk = VirtioBlk::new(16 * SECTOR_SIZE);
    assert!(restored_blk.restore_state(&blk_bytes));
    assert_eq!(restored_blk.snapshot_state(), blk_bytes);
    assert_eq!(restored_blk.status(), blk.status());
    assert!(restored_blk.features_ok());
    assert!(restored_blk.ready());
    assert!(restored_blk.queue_ready());
    assert_eq!(restored_blk.driver_features(), blk.driver_features());
    assert_eq!(restored_blk.negotiated_features(), blk.negotiated_features());
    assert_eq!(restored_blk.completed(), blk.completed());
    assert_eq!(restored_blk.last_status(), blk.last_status());
    assert_eq!(restored_blk.interrupt_status(), blk.interrupt_status());

    let (rng, rng_bytes) = rng_source();
    assert_eq!(rng.completed(), 1);
    assert!(rng.bytes_generated() > 0);
    assert!(rng.queue_ready());
    let mut restored_rng = VirtioRng::new();
    assert!(restored_rng.restore_state(&rng_bytes));
    assert_eq!(restored_rng.snapshot_state(), rng_bytes);
    assert_eq!(restored_rng.status(), rng.status());
    assert_eq!(restored_rng.completed(), rng.completed());
    assert_eq!(restored_rng.bytes_generated(), rng.bytes_generated());
    assert_eq!(restored_rng.interrupt_status(), rng.interrupt_status());
    assert!(restored_rng.queue_ready());

    let (balloon, balloon_bytes) = balloon_source();
    assert_eq!(balloon.ballooned_pages(), 2);
    assert_eq!(balloon.ballooned_pfns(), vec![3, 7]);
    let mut restored_balloon = VirtioBalloon::new();
    assert!(restored_balloon.restore_state(&balloon_bytes));
    assert_eq!(restored_balloon.snapshot_state(), balloon_bytes);
    assert_eq!(restored_balloon.ballooned_pages(), 2);
    assert_eq!(restored_balloon.ballooned_pfns(), vec![3, 7]);
    assert!(restored_balloon.is_ballooned(3));
    assert!(restored_balloon.is_ballooned(7));
    assert_eq!(restored_balloon.status(), balloon.status());
    assert_eq!(restored_balloon.completed(), balloon.completed());
    assert_eq!(restored_balloon.interrupt_status(), balloon.interrupt_status());
    assert!(restored_balloon.read(virtio_balloon::CONFIG_NUM_PAGES) == 2);

    let (console, console_bytes) = console_source();
    assert_eq!(console.output(), b"OUT");
    assert_eq!(console.pending_input(), 4);
    let mut restored_console = VirtioConsole::new();
    assert!(restored_console.restore_state(&console_bytes));
    assert_eq!(restored_console.snapshot_state(), console_bytes);
    assert_eq!(restored_console.output(), b"OUT");
    assert_eq!(restored_console.pending_input(), 4);
    assert_eq!(restored_console.status(), console.status());
    assert_eq!(restored_console.interrupt_status(), console.interrupt_status());
    assert!(restored_console.rx_ready());
    assert!(restored_console.tx_ready());

    let (mut net, net_bytes) = net_source();
    assert_eq!(net.frames_received(), 1);
    assert_eq!(net.frames_sent(), 1);
    assert_eq!(net.output(), b"tx-payload");
    assert!(!net.link_up());
    let mut restored_net = VirtioNet::new();
    assert!(restored_net.restore_state(&net_bytes));
    assert_eq!(restored_net.snapshot_state(), net_bytes);
    assert_eq!(restored_net.frames_received(), net.frames_received());
    assert_eq!(restored_net.frames_sent(), net.frames_sent());
    assert_eq!(restored_net.output(), b"tx-payload");
    assert_eq!(restored_net.drain_frames(), net.drain_frames());
    assert!(!restored_net.link_up());
    assert_eq!(restored_net.status(), net.status());
    assert_eq!(restored_net.interrupt_status(), net.interrupt_status());
    assert!(restored_net.rx_ready());
    assert!(restored_net.tx_ready());

    let (vsock, vsock_bytes) = vsock_source();
    assert_eq!(vsock.requests(), 2);
    assert_eq!(vsock.responses(), 1);
    assert_eq!(vsock.pending_rx(), 1);
    let mut restored_vsock = VirtioVsock::new();
    assert!(restored_vsock.restore_state(&vsock_bytes));
    assert_eq!(restored_vsock.snapshot_state(), vsock_bytes);
    assert_eq!(restored_vsock.requests(), 2);
    assert_eq!(restored_vsock.responses(), 1);
    assert_eq!(restored_vsock.pending_rx(), 1);
    assert_eq!(restored_vsock.status(), vsock.status());
    assert_eq!(restored_vsock.interrupt_status(), vsock.interrupt_status());
    assert!(restored_vsock.ready());
}

#[test]
fn split_queue_cursor_positions_survive_roundtrip() {
    let mut memory = Memory::new();
    let mut blk = VirtioBlk::new(16 * SECTOR_SIZE);
    enable_modern_features(&mut |o, v| blk.write(o, v, &mut memory), 0);
    configure_queue(
        &mut |o, v| blk.write(o, v, &mut memory),
        0,
        u32::from(QUEUE_SIZE),
        Q0_DESC,
        Q0_AVAIL,
        Q0_USED,
    );
    blk.write(0x070, 1 | 2 | 8 | 4, &mut memory);
    let mut header = [0u8; 16];
    header[..4].copy_from_slice(&request::FLUSH.to_le_bytes());
    memory.write(BUF0, &header);
    put_descriptor(
        &mut memory,
        Q0_DESC,
        0,
        Descriptor {
            addr: BUF0,
            len: 16,
            flags: DESC_F_NEXT,
            next: 1,
        },
    );
    put_descriptor(
        &mut memory,
        Q0_DESC,
        1,
        Descriptor {
            addr: BUF1,
            len: 1,
            flags: DESC_F_WRITE,
            next: 0,
        },
    );
    publish(&mut memory, Q0_AVAIL, 1, 0);
    blk.write(0x050, 0, &mut memory);
    assert_eq!(blk.last_status(), request_status::OK);
    assert_eq!(memory.read_u32(Q0_USED + 4), 0);
    assert_eq!(memory.read_u32(Q0_USED + 8), 0);
    let bytes = blk.snapshot_state();
    let mut restored = VirtioBlk::new(16 * SECTOR_SIZE);
    assert!(restored.restore_state(&bytes));
    // A second request starts from the restored used index, not a fresh one.
    put_descriptor(
        &mut memory,
        Q0_DESC,
        2,
        Descriptor {
            addr: BUF0,
            len: 16,
            flags: DESC_F_NEXT,
            next: 3,
        },
    );
    put_descriptor(
        &mut memory,
        Q0_DESC,
        3,
        Descriptor {
            addr: BUF1,
            len: 1,
            flags: DESC_F_WRITE,
            next: 0,
        },
    );
    publish(&mut memory, Q0_AVAIL, 2, 2);
    restored.write(0x050, 0, &mut memory);
    assert_eq!(restored.completed(), 2);
    assert_eq!(memory.read_u16(Q0_USED + 2), 2);
    assert_eq!(memory.read_u32(Q0_USED + 12), 2);
}

#[test]
fn blk_restore_preserves_features_ok_driver_ok_and_access_mode() {
    let mut memory = Memory::new();
    let mut source = VirtioBlk::new_read_only(16 * SECTOR_SIZE);
    enable_modern_features(&mut |o, v| source.write(o, v, &mut memory), 0x20);
    configure_queue(
        &mut |o, v| source.write(o, v, &mut memory),
        0,
        u32::from(QUEUE_SIZE),
        Q0_DESC,
        Q0_AVAIL,
        Q0_USED,
    );
    let ready =
        blk_status::ACKNOWLEDGE | blk_status::DRIVER | blk_status::FEATURES_OK | blk_status::DRIVER_OK;
    source.write(0x070, ready, &mut memory);
    assert!(source.read_only());
    assert!(source.features_ok());
    assert!(source.ready());
    assert_ne!(source.negotiated_features() & u64::from(virtio_blk::feature_lo::RO), 0);
    let bytes = source.snapshot_state();

    // Access mode is host policy: a read-only snapshot is refused by a
    // writable device and leaves it untouched.
    let mut writable = VirtioBlk::new(16 * SECTOR_SIZE);
    let before = writable.snapshot_state();
    assert!(!writable.read_only());
    assert!(!writable.restore_state(&bytes));
    assert!(!writable.read_only());
    assert_eq!(writable.snapshot_state(), before);

    let mut target = VirtioBlk::new_read_only(16 * SECTOR_SIZE);
    assert!(target.read_only());
    assert!(target.restore_state(&bytes));
    assert!(target.read_only());
    assert!(target.features_ok());
    assert!(target.ready());
    assert_eq!(target.status(), ready);
    assert_eq!(target.driver_features(), source.driver_features());
    assert_eq!(target.negotiated_features(), source.negotiated_features());
    assert!(target.queue_ready());
    assert_eq!(target.snapshot_state(), bytes);
}

trait Restorable {
    fn restore(&mut self, bytes: &[u8]) -> bool;
}

impl Restorable for VirtioBlk {
    fn restore(&mut self, bytes: &[u8]) -> bool {
        self.restore_state(bytes)
    }
}
impl Restorable for VirtioRng {
    fn restore(&mut self, bytes: &[u8]) -> bool {
        self.restore_state(bytes)
    }
}
impl Restorable for VirtioBalloon {
    fn restore(&mut self, bytes: &[u8]) -> bool {
        self.restore_state(bytes)
    }
}
impl Restorable for VirtioConsole {
    fn restore(&mut self, bytes: &[u8]) -> bool {
        self.restore_state(bytes)
    }
}
impl Restorable for VirtioNet {
    fn restore(&mut self, bytes: &[u8]) -> bool {
        self.restore_state(bytes)
    }
}
impl Restorable for VirtioVsock {
    fn restore(&mut self, bytes: &[u8]) -> bool {
        self.restore_state(bytes)
    }
}

fn check_corruption<T: Restorable>(name: &str, bytes: &[u8], mut fresh: impl FnMut() -> T) {
    for cut in 0..bytes.len() {
        let mut target = fresh();
        assert!(
            !target.restore(&bytes[..cut]),
            "{name}: truncated at {cut} accepted"
        );
    }
    let mut trailing = bytes.to_vec();
    trailing.push(0);
    let mut target = fresh();
    assert!(!target.restore(&trailing), "{name}: trailing byte accepted");
    let mut wrong_id = bytes.to_vec();
    wrong_id[0] ^= 0x4D;
    let mut target = fresh();
    assert!(!target.restore(&wrong_id), "{name}: wrong id accepted");
    let mut future = bytes.to_vec();
    future[4..6].copy_from_slice(&2u16.to_le_bytes());
    future[6..8].copy_from_slice(&2u16.to_le_bytes());
    let mut target = fresh();
    assert!(!target.restore(&future), "{name}: future version accepted");
    let mut flags = bytes.to_vec();
    flags[8..12].copy_from_slice(&1u32.to_le_bytes());
    let mut target = fresh();
    assert!(!target.restore(&flags), "{name}: nonzero flags accepted");
    let mut bad_status = bytes.to_vec();
    bad_status[12..16].copy_from_slice(&4u32.to_le_bytes());
    let mut target = fresh();
    assert!(!target.restore(&bad_status), "{name}: DRIVER_OK without FEATURES_OK accepted");
    // Every single-byte corruption must fail without panicking.
    for index in 0..bytes.len() {
        for mask in [0x01u8, 0x80, 0xFF] {
            let mut mutated = bytes.to_vec();
            mutated[index] ^= mask;
            let mut target = fresh();
            let _ = target.restore(&mutated);
        }
    }
}

#[test]
fn corrupted_sections_are_rejected_without_panicking() {
    let (_, blk) = blk_source();
    check_corruption("blk", &blk, || VirtioBlk::new(16 * SECTOR_SIZE));
    let (_, rng) = rng_source();
    check_corruption("rng", &rng, || VirtioRng::new());
    let (_, balloon) = balloon_source();
    check_corruption("balloon", &balloon, || VirtioBalloon::new());
    let (_, console) = console_source();
    check_corruption("console", &console, || VirtioConsole::new());
    let (_, net) = net_source();
    check_corruption("net", &net, || VirtioNet::new());
    let (_, vsock) = vsock_source();
    check_corruption("vsock", &vsock, || VirtioVsock::new());
}

#[test]
fn parsing_forged_fields_never_panics() {
    let (_, net) = net_source();
    for len in 0..=net.len().min(400) {
        let mut forged = vec![0xFFu8; len];
        if len >= 12 {
            forged[4..6].copy_from_slice(&1u16.to_le_bytes());
            forged[6..8].copy_from_slice(&1u16.to_le_bytes());
            forged[8..12].fill(0);
        }
        let mut target = VirtioNet::new();
        let _ = target.restore_state(&forged);
    }
    let mut target = VirtioBlk::new(16 * SECTOR_SIZE);
    let _ = target.restore_state(&[0xFF; 256]);
    let mut target = VirtioBalloon::new();
    let _ = target.restore_state(&[0xFF; 256]);
    let mut target = VirtioVsock::new();
    let _ = target.restore_state(&[0xFF; 256]);
}

fn rejects_queue_mismatch<T: Restorable>(
    name: &str,
    bytes: &[u8],
    offsets: &[usize],
    mut fresh: impl FnMut() -> T,
) {
    for &offset in offsets {
        let mut bad = bytes.to_vec();
        bad[offset] ^= 0xFF;
        let mut target = fresh();
        assert!(
            !target.restore(&bad),
            "{name}: queue mismatch at byte {offset} accepted"
        );
    }
}

#[test]
fn queue_registers_and_views_must_agree_on_restore() {
    let (_, blk) = blk_source();
    rejects_queue_mismatch("blk", &blk, &[83, 84, 94], || {
        VirtioBlk::new(16 * SECTOR_SIZE)
    });
    let (_, rng) = rng_source();
    rejects_queue_mismatch("rng", &rng, &[82, 83, 93], VirtioRng::new);
    let (_, balloon) = balloon_source();
    rejects_queue_mismatch("balloon", &balloon, &[82, 109, 110, 120, 141, 151], VirtioBalloon::new);
    let (_, console) = console_source();
    rejects_queue_mismatch("console", &console, &[82, 109, 110, 120, 141, 151], VirtioConsole::new);
    let (_, net) = net_source();
    rejects_queue_mismatch("net", &net, &[82, 109, 110, 120, 141, 151], VirtioNet::new);
    let (_, vsock) = vsock_source();
    rejects_queue_mismatch("vsock", &vsock, &[82, 109, 110, 120, 141, 151], VirtioVsock::new);
}

#[test]
fn restored_console_and_net_continue_servicing_queues() {
    let (_, console_bytes) = console_source();
    let mut console = VirtioConsole::new();
    assert!(console.restore_state(&console_bytes));
    assert_eq!(console.pending_input(), 4);
    let mut memory = Memory::new();
    put_descriptor(
        &mut memory,
        Q0_DESC,
        1,
        Descriptor {
            addr: BUF0,
            len: 16,
            flags: DESC_F_WRITE,
            next: 0,
        },
    );
    publish(&mut memory, Q0_AVAIL, 2, 1);
    console.write(0x050, 0, &mut memory);
    assert_eq!(memory.bytes_at(BUF0, 4), b"tail");
    assert_eq!(console.pending_input(), 0);
    assert_eq!(memory.read_u16(Q0_USED + 2), 2);
    assert_eq!(memory.read_u32(Q0_USED + 12), 1);
    memory.write(BUF1, b"RE");
    put_descriptor(
        &mut memory,
        Q1_DESC,
        1,
        Descriptor {
            addr: BUF1,
            len: 2,
            flags: 0,
            next: 0,
        },
    );
    publish(&mut memory, Q1_AVAIL, 2, 1);
    console.write(0x050, 1, &mut memory);
    assert_eq!(console.drain_output(), b"OUTRE");

    let (_, net_bytes) = net_source();
    let mut net = VirtioNet::new();
    assert!(net.restore_state(&net_bytes));
    assert_eq!(net.frames_received(), 1);
    assert_eq!(net.frames_sent(), 1);
    assert_eq!(net.output(), b"tx-payload");
    assert!(!net.link_up());
    net.set_link_up(true);
    let mut memory = Memory::new();
    net.push_frame(b"second");
    put_descriptor(
        &mut memory,
        Q0_DESC,
        1,
        Descriptor {
            addr: BUF0,
            len: 64,
            flags: DESC_F_WRITE,
            next: 0,
        },
    );
    publish(&mut memory, Q0_AVAIL, 2, 1);
    net.write(0x050, 0, &mut memory);
    assert_eq!(memory.bytes_at(BUF0 + 10, 6), b"second");
    assert_eq!(net.frames_received(), 2);
    let mut packet = [0u8; 14];
    packet[10..].copy_from_slice(b"next");
    memory.write(BUF1, &packet);
    put_descriptor(
        &mut memory,
        Q1_DESC,
        1,
        Descriptor {
            addr: BUF1,
            len: 14,
            flags: 0,
            next: 0,
        },
    );
    publish(&mut memory, Q1_AVAIL, 2, 1);
    net.write(0x050, 1, &mut memory);
    assert_eq!(net.frames_sent(), 2);
    assert!(net.output().ends_with(b"next"));
}
