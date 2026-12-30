//! L2: s9vm graphical console device models.
//!
//! Pure host tests for the phase 2-4 models: Bochs VBE (`vbe.rs`), PS/2 mouse
//! (`mouse.rs`), virtio-gpu 2D (`virtio_gpu.rs`) and virtio-input
//! (`virtio_input.rs`).

extern crate alloc;

#[path = "../../kernel/src/s9vm/state.rs"]
mod state;
#[path = "../../kernel/src/s9vm/virtio.rs"]
mod virtio;
#[path = "../../kernel/src/s9vm/virtio_gpu.rs"]
mod virtio_gpu;
#[path = "../../kernel/src/s9vm/virtio_input.rs"]
mod virtio_input;
#[path = "../../kernel/src/s9vm/mouse.rs"]
mod mouse;
#[path = "../../kernel/src/s9vm/vbe.rs"]
mod vbe;

use alloc::vec::Vec;
use mouse::{decode_packet, Ps2Mouse};
use vbe::{enable, index, Vbe, LFB_BASE, MAX_HEIGHT, MAX_LFB_BYTES, MAX_WIDTH, VBE_ID};
use virtio::{
    Descriptor, QueueMemory, DESC_F_NEXT, DESC_F_WRITE,
};
use virtio_gpu::{cmd, resp, reg, VirtioGpu};
use virtio_input::{cfg, VirtioInput};

const DESC: u64 = 0x1000;
const AVAIL: u64 = 0x2000;
const USED: u64 = 0x3000;
const BUFFERS: u64 = 0x4000;
const QUEUE_SIZE: u16 = 8;

const STATUS_DESC: u64 = 0x1100;
const STATUS_AVAIL: u64 = 0x2100;
const STATUS_USED: u64 = 0x3100;

/// Identity-mapped guest memory backed by a byte vector.
struct Memory {
    bytes: Vec<u8>,
}

impl Memory {
    fn new() -> Self {
        Self {
            bytes: alloc::vec![0u8; 0x8000],
        }
    }

    fn write_bytes(&mut self, gpa: u64, bytes: &[u8]) {
        self.write_gpa(gpa, bytes);
    }

    fn read_bytes(&self, gpa: u64, len: usize) -> &[u8] {
        &self.bytes[gpa as usize..gpa as usize + len]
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

fn write_desc(memory: &mut Memory, base: u64, index: u16, descriptor: Descriptor) {
    memory.write_bytes(base + u64::from(index) * 16, &descriptor.encode());
}

fn used_entry_at(memory: &Memory, used: u64, slot: u16) -> (u32, u32) {
    let gpa = used + 4 + u64::from(slot) * 8;
    let id = u32::from_le_bytes(memory.read_bytes(gpa, 4).try_into().unwrap());
    let len = u32::from_le_bytes(memory.read_bytes(gpa + 4, 4).try_into().unwrap());
    (id, len)
}

fn publish_avail(memory: &mut Memory, avail: u64, head: u16) {
    let index = memory.read_u16(avail + 2).unwrap();
    let slot = index % QUEUE_SIZE;
    memory.write_u16(avail + 4 + u64::from(slot) * 2, head);
    memory.write_u16(avail + 2, index.wrapping_add(1));
}

fn push_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn push_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn read_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
}

fn read_u64(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
}

// ---------------------------------------------------------------------------
// VBE
// ---------------------------------------------------------------------------

fn vbe_write(device: &mut Vbe, register: u16, value: u16) {
    device.port_out(vbe::INDEX_PORT, register);
    device.port_out(vbe::DATA_PORT, value);
}

#[test]
fn vbe_reports_interface_id() {
    let mut device = Vbe::default();
    device.port_out(vbe::INDEX_PORT, index::ID);
    assert_eq!(device.port_in(vbe::DATA_PORT), VBE_ID);
    assert_eq!(device.port_in(vbe::INDEX_PORT), index::ID);
}

#[test]
fn vbe_combined_index_data_write_sets_register() {
    let mut device = Vbe::default();
    device.port_out(
        vbe::INDEX_PORT,
        ((enable::ENABLED | enable::LFB) << 8) | index::ENABLE,
    );
    assert_eq!(device.enable, enable::ENABLED | enable::LFB);
    device.port_out(vbe::INDEX_PORT, index::ENABLE);
    assert_eq!(
        device.port_in(vbe::DATA_PORT),
        enable::ENABLED | enable::LFB
    );
}

#[test]
fn vbe_configures_1024x768x32_lfb() {
    let mut device = Vbe::default();
    vbe_write(&mut device, index::XRES, 1024);
    vbe_write(&mut device, index::YRES, 768);
    vbe_write(&mut device, index::BPP, 32);
    vbe_write(&mut device, index::VIRT_WIDTH, 1024);
    vbe_write(&mut device, index::VIRT_HEIGHT, 768);
    vbe_write(&mut device, index::X_OFFSET, 0);
    vbe_write(&mut device, index::Y_OFFSET, 0);
    vbe_write(&mut device, index::ENABLE, enable::ENABLED | enable::LFB);

    device.port_out(vbe::INDEX_PORT, index::XRES);
    assert_eq!(device.port_in(vbe::DATA_PORT), 1024);
    device.port_out(vbe::INDEX_PORT, index::BPP);
    assert_eq!(device.port_in(vbe::DATA_PORT), 32);

    let config = device.config().expect("valid VBE mode");
    assert_eq!(config.base, LFB_BASE);
    assert_eq!(config.width, 1024);
    assert_eq!(config.height, 768);
    assert_eq!(config.bpp, 32);
    assert_eq!(config.stride, 1024 * 4);
    assert_eq!(config.len, 1024 * 768 * 4);
    assert_eq!(config.format, vbe::PixelFormat::Xrgb8888);
    assert_eq!(vbe::lfb_len(), MAX_LFB_BYTES as usize);
    assert!(config.len <= MAX_LFB_BYTES);
}

#[test]
fn vbe_rejects_invalid_modes() {
    let mut device = Vbe::default();
    assert_eq!(device.config(), None, "disabled");

    vbe_write(&mut device, index::XRES, 1280);
    vbe_write(&mut device, index::YRES, 768);
    vbe_write(&mut device, index::BPP, 32);
    vbe_write(&mut device, index::ENABLE, enable::ENABLED | enable::LFB);
    assert_eq!(device.config(), None, "width above bound");

    vbe_write(&mut device, index::XRES, 1024);
    vbe_write(&mut device, index::YRES, MAX_HEIGHT + 1);
    assert_eq!(device.config(), None, "height above bound");

    vbe_write(&mut device, index::YRES, 768);
    vbe_write(&mut device, index::BPP, 7);
    assert_eq!(device.config(), None, "unsupported bpp");
    vbe_write(&mut device, index::BPP, 0);
    assert_eq!(device.config(), None, "zero bpp");

    vbe_write(&mut device, index::BPP, 32);
    vbe_write(&mut device, index::VIRT_WIDTH, 512);
    vbe_write(&mut device, index::VIRT_HEIGHT, 768);
    assert_eq!(device.config(), None, "virtual narrower than visible");

    vbe_write(&mut device, index::VIRT_WIDTH, 1024);
    vbe_write(&mut device, index::X_OFFSET, 1);
    assert_eq!(device.config(), None, "visible area outside virtual screen");

    vbe_write(&mut device, index::X_OFFSET, 0);
    vbe_write(&mut device, index::ENABLE, enable::LFB);
    assert_eq!(device.config(), None, "LFB without ENABLED");
}

#[test]
fn vbe_accepts_unset_virtual_dimensions_and_other_formats() {
    let mut device = Vbe::default();
    vbe_write(&mut device, index::XRES, 640);
    vbe_write(&mut device, index::YRES, 480);
    vbe_write(&mut device, index::BPP, 24);
    vbe_write(&mut device, index::ENABLE, enable::ENABLED);
    let config = device.config().expect("24 bpp with default virtual size");
    assert_eq!(config.virt_width, 640);
    assert_eq!(config.virt_height, 480);
    assert_eq!(config.format, vbe::PixelFormat::Rgb888);
    assert_eq!(config.stride, 640 * 3);
    assert_eq!(config.len, 640 * 480 * 3);
    assert!(config.width <= MAX_WIDTH && config.height <= MAX_HEIGHT);
}

// ---------------------------------------------------------------------------
// PS/2 mouse
// ---------------------------------------------------------------------------

#[test]
fn mouse_self_test_and_config_byte_use_status_port() {
    let mut device = Ps2Mouse::new();
    assert!(!device.aux_enabled());
    device.port_out(mouse::STATUS_PORT, 0xAA);
    let status = device.port_in(mouse::STATUS_PORT);
    assert_ne!(status & mouse::STATUS_OUTPUT_FULL, 0);
    assert_eq!(status & mouse::STATUS_AUX, 0, "controller reply is not aux");
    assert_eq!(device.read_data(), Some(mouse::PS2_SELFTEST_OK));
    assert!(!device.has_data());

    device.port_out(mouse::STATUS_PORT, 0x60);
    device.port_out(mouse::DATA_PORT, 0x47);
    assert_eq!(device.config(), 0x47);
    device.port_out(mouse::STATUS_PORT, 0x20);
    assert_eq!(device.read_data(), Some(0x47));
}

#[test]
fn mouse_enables_aux_and_queues_signed_packets() {
    let mut device = Ps2Mouse::new();
    device.write_command(0xA8);
    assert!(device.aux_enabled());

    assert!(device.push_state(5, -3, 0x01));
    let status = device.port_in(mouse::STATUS_PORT);
    assert_ne!(status & mouse::STATUS_OUTPUT_FULL, 0);
    assert_ne!(status & mouse::STATUS_AUX, 0);
    assert!(device.has_data());
    assert!(device.irq_pending());

    let bytes = [
        device.read_data().unwrap(),
        device.read_data().unwrap(),
        device.read_data().unwrap(),
    ];
    assert_eq!(bytes, [0x09, 5, 0xFD]);
    let packet = decode_packet(bytes).unwrap();
    assert_eq!(packet.buttons, 1);
    assert_eq!(packet.dx, 5);
    assert_eq!(packet.dy, -3);
    assert!(!device.has_data());
    assert!(!device.irq_pending());
}

#[test]
fn mouse_masks_button_bits_and_decodes_extremes() {
    let mut device = Ps2Mouse::new();
    assert!(device.push_state(-100, 127, 0xFF));
    let bytes = [
        device.read_data().unwrap(),
        device.read_data().unwrap(),
        device.read_data().unwrap(),
    ];
    assert_eq!(bytes[0], 0x08 | 0x07);
    let packet = decode_packet(bytes).unwrap();
    assert_eq!(packet.buttons, 7);
    assert_eq!(packet.dx, -100);
    assert_eq!(packet.dy, 127);
    assert_eq!(decode_packet([0, 0, 0]), None);
}

#[test]
fn mouse_command_via_d4_is_acknowledged_as_aux() {
    let mut device = Ps2Mouse::new();
    device.write_command(0xA8);
    device.write_command(0xD4);
    device.write_data(0xF4);
    let status = device.port_in(mouse::STATUS_PORT);
    assert_ne!(status & mouse::STATUS_AUX, 0);
    assert_eq!(device.read_data(), Some(mouse::PS2_ACK));
    assert!(device.reporting());

    device.write_command(0xD4);
    device.write_data(0xFF);
    assert_eq!(device.read_data(), Some(mouse::PS2_ACK));
    assert_eq!(device.read_data(), Some(mouse::PS2_RESET_OK));
    assert_eq!(device.read_data(), Some(0x00));
    assert!(!device.reporting());
}

#[test]
fn mouse_output_queue_is_bounded_and_drops_whole_packets() {
    let mut device = Ps2Mouse::new();
    let mut accepted = 0u32;
    for i in 0..40u8 {
        if device.push_state(i as i8, 0, 0) {
            accepted += 1;
        }
    }
    assert_eq!(accepted, (mouse::OUTPUT_CAPACITY / 3) as u32);
    assert_eq!(device.pending_bytes(), (mouse::OUTPUT_CAPACITY / 3) * 3);
    assert_eq!(device.dropped_packets(), 40 - u64::from(accepted));
    // A dropped packet leaves no partial packet behind.
    while device.read_data().is_some() {}
    assert!(!device.has_data());
}

// ---------------------------------------------------------------------------
// virtio-gpu
// ---------------------------------------------------------------------------

fn setup_gpu_queue(memory: &mut Memory, device: &mut VirtioGpu, queue: u32) {
    device.write(reg::QUEUE_SEL, queue, memory);
    device.write(reg::QUEUE_NUM, u32::from(QUEUE_SIZE), memory);
    device.write(reg::QUEUE_DESC_LOW, DESC as u32, memory);
    device.write(reg::QUEUE_DESC_HIGH, 0, memory);
    device.write(reg::QUEUE_AVAIL_LOW, AVAIL as u32, memory);
    device.write(reg::QUEUE_AVAIL_HIGH, 0, memory);
    device.write(reg::QUEUE_USED_LOW, USED as u32, memory);
    device.write(reg::QUEUE_USED_HIGH, 0, memory);
    device.write(reg::QUEUE_READY, 1, memory);
}

fn gpu_command(kind: u32, flags: u32, fence: u64, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    push_u32(&mut out, kind);
    push_u32(&mut out, flags);
    push_u64(&mut out, fence);
    push_u32(&mut out, 0); // ctx_id
    push_u32(&mut out, 0); // ring_idx + padding
    out.extend_from_slice(body);
    out
}

fn gpu_rect(out: &mut Vec<u8>, x: u32, y: u32, w: u32, h: u32) {
    push_u32(out, x);
    push_u32(out, y);
    push_u32(out, w);
    push_u32(out, h);
}

struct GpuHarness {
    memory: Memory,
    device: VirtioGpu,
    avail: u16,
    used: u16,
}

impl GpuHarness {
    fn new() -> Self {
        let mut memory = Memory::new();
        let mut device = VirtioGpu::new();
        setup_gpu_queue(&mut memory, &mut device, virtio_gpu::QUEUE_CONTROL);
        setup_gpu_queue(&mut memory, &mut device, virtio_gpu::QUEUE_CURSOR);
        device.write(
            reg::STATUS,
            virtio_gpu::status::ACKNOWLEDGE
                | virtio_gpu::status::DRIVER
                | virtio_gpu::status::FEATURES_OK
                | virtio_gpu::status::DRIVER_OK,
            &mut memory,
        );
        Self {
            memory,
            device,
            avail: 0,
            used: 0,
        }
    }

    fn submit(&mut self, command: &[u8], response_capacity: u32) -> (u32, u32, Vec<u8>) {
        let out = BUFFERS + 0x100;
        let response = BUFFERS + 0x400;
        self.memory.write_bytes(out, command);
        write_desc(
            &mut self.memory,
            DESC,
            0,
            Descriptor {
                addr: out,
                len: command.len() as u32,
                flags: DESC_F_NEXT,
                next: 1,
            },
        );
        write_desc(
            &mut self.memory,
            DESC,
            1,
            Descriptor {
                addr: response,
                len: response_capacity,
                flags: DESC_F_WRITE,
                next: 0,
            },
        );
        let slot = self.avail % QUEUE_SIZE;
        self.memory
            .write_u16(AVAIL + 4 + u64::from(slot) * 2, 0);
        self.avail = self.avail.wrapping_add(1);
        self.memory.write_u16(AVAIL + 2, self.avail);
        self.device
            .write(reg::QUEUE_NOTIFY, virtio_gpu::QUEUE_CONTROL, &mut self.memory);
        let (id, len) = used_entry_at(&self.memory, USED, self.used % QUEUE_SIZE);
        self.used = self.used.wrapping_add(1);
        let bytes = self
            .memory
            .read_bytes(response, core::cmp::min(len, response_capacity) as usize)
            .to_vec();
        (id, len, bytes)
    }
}

fn response_type(bytes: &[u8]) -> u32 {
    read_u32(bytes, 0)
}

#[test]
fn gpu_transport_identity_features_and_config() {
    let mut memory = Memory::new();
    let mut device = VirtioGpu::new();
    assert_eq!(device.read(reg::MAGIC), virtio_gpu::MAGIC);
    assert_eq!(device.read(reg::VERSION), virtio_gpu::VERSION);
    assert_eq!(device.read(reg::DEVICE_ID), 16);
    assert_eq!(device.read(reg::QUEUE_NUM_MAX), u32::from(virtio_gpu::QUEUE_NUM_MAX));
    assert_eq!(device.read(reg::DEVICE_FEATURES), 0);
    device.write(reg::DEVICE_FEATURES_SEL, 1, &mut memory);
    assert_eq!(device.read(reg::DEVICE_FEATURES) & 1, 1);
    // Negotiate VERSION_1.
    device.write(reg::DRIVER_FEATURES_SEL, 1, &mut memory);
    device.write(reg::DRIVER_FEATURES, 1, &mut memory);
    device.write(
        reg::STATUS,
        virtio_gpu::status::ACKNOWLEDGE
            | virtio_gpu::status::DRIVER
            | virtio_gpu::status::FEATURES_OK,
        &mut memory,
    );
    assert_ne!(device.status() & virtio_gpu::status::FEATURES_OK, 0);
    assert!(!device.ready());
    device.write(
        reg::STATUS,
        virtio_gpu::status::ACKNOWLEDGE
            | virtio_gpu::status::DRIVER
            | virtio_gpu::status::FEATURES_OK
            | virtio_gpu::status::DRIVER_OK,
        &mut memory,
    );
    assert!(device.ready());

    assert_eq!(device.read(reg::CONFIG), 0);
    assert_eq!(device.read(reg::CONFIG_NUM_SCANOUTS), 1);
    device.raise_config_event(1);
    assert_eq!(device.read(reg::CONFIG), 1);
    assert_ne!(
        device.interrupt_status() & virtio_gpu::interrupt::CONFIG,
        0
    );
    device.write(reg::CONFIG_EVENTS_CLEAR, 1, &mut memory);
    assert_eq!(device.read(reg::CONFIG), 0);
    let _ = &mut device;
}

#[test]
fn gpu_get_display_info_reports_one_scanout() {
    let mut harness = GpuHarness::new();
    assert!(harness.device.control_ready());
    assert!(harness.device.cursor_ready());
    let command = gpu_command(cmd::GET_DISPLAY_INFO, 0, 0, &[]);
    let (id, len, bytes) = harness.submit(&command, 4096);
    assert_eq!(id, 0);
    assert_eq!(len, 408);
    assert_eq!(bytes.len(), 408);
    assert_eq!(response_type(&bytes), resp::OK_DISPLAY_INFO);
    let pmode = 24;
    assert_eq!(read_u32(&bytes, pmode), 0); // x
    assert_eq!(read_u32(&bytes, pmode + 4), 0); // y
    assert_eq!(read_u32(&bytes, pmode + 8), 1024);
    assert_eq!(read_u32(&bytes, pmode + 12), 768);
    assert_eq!(read_u32(&bytes, pmode + 16), 1); // enabled
    assert_eq!(read_u32(&bytes, pmode + 24), 0); // second scanout empty
}

#[test]
fn gpu_create_attach_transfer_flush_and_unref() {
    let mut harness = GpuHarness::new();

    let mut body = Vec::new();
    push_u32(&mut body, 7); // resource id
    push_u32(&mut body, virtio_gpu::FORMAT_B8G8R8A8_UNORM);
    push_u32(&mut body, 64);
    push_u32(&mut body, 48);
    let (_, _, bytes) = harness.submit(
        &gpu_command(cmd::RESOURCE_CREATE_2D, 0, 0, &body),
        4096,
    );
    assert_eq!(response_type(&bytes), resp::OK_NODATA);
    assert_eq!(harness.device.resources().len(), 1);
    assert_eq!(harness.device.resource(7).unwrap().width, 64);
    assert_eq!(harness.device.resource_bytes(), 64 * 48 * 4);

    let mut attach = Vec::new();
    push_u32(&mut attach, 7);
    push_u32(&mut attach, 1);
    push_u64(&mut attach, 0x1_0000);
    push_u32(&mut attach, 64 * 48 * 4);
    push_u32(&mut attach, 0);
    let (_, _, bytes) = harness.submit(
        &gpu_command(cmd::RESOURCE_ATTACH_BACKING, 0, 0, &attach),
        4096,
    );
    assert_eq!(response_type(&bytes), resp::OK_NODATA);
    let backings = &harness.device.resource(7).unwrap().backings;
    assert_eq!(backings.len(), 1);
    assert_eq!(backings[0].addr, 0x1_0000);
    assert_eq!(backings[0].len, 64 * 48 * 4);

    let mut transfer = Vec::new();
    gpu_rect(&mut transfer, 0, 0, 64, 48);
    push_u64(&mut transfer, 0);
    push_u32(&mut transfer, 7);
    push_u32(&mut transfer, 0);
    let (_, _, bytes) = harness.submit(
        &gpu_command(cmd::TRANSFER_TO_HOST_2D, 0, 0, &transfer),
        4096,
    );
    assert_eq!(response_type(&bytes), resp::OK_NODATA);
    assert_eq!(harness.device.pending_transfers().len(), 1);
    let transfers = harness.device.take_transfers();
    assert_eq!(transfers.len(), 1);
    assert_eq!(transfers[0].resource_id, 7);
    assert_eq!(transfers[0].rect.w, 64);
    assert!(harness.device.take_transfers().is_empty());

    let mut flush = Vec::new();
    push_u32(&mut flush, 7);
    push_u32(&mut flush, 0);
    gpu_rect(&mut flush, 1, 2, 10, 10);
    let (_, _, bytes) = harness.submit(
        &gpu_command(cmd::RESOURCE_FLUSH, 0, 0, &flush),
        4096,
    );
    assert_eq!(response_type(&bytes), resp::OK_NODATA);
    let flushes = harness.device.take_flushes();
    assert_eq!(flushes.len(), 1);
    assert_eq!(flushes[0].rect.x, 1);
    assert_eq!(flushes[0].rect.y, 2);
    assert_eq!(flushes[0].rect.w, 10);
    assert_eq!(flushes[0].rect.h, 10);

    let mut set_scanout = Vec::new();
    gpu_rect(&mut set_scanout, 0, 0, 64, 48);
    push_u32(&mut set_scanout, 0); // scanout id
    push_u32(&mut set_scanout, 7);
    let (_, _, bytes) = harness.submit(
        &gpu_command(cmd::SET_SCANOUT, 0, 0, &set_scanout),
        4096,
    );
    assert_eq!(response_type(&bytes), resp::OK_NODATA);
    assert_eq!(harness.device.scanout_resource(), Some(7));

    let mut detach = Vec::new();
    push_u32(&mut detach, 7);
    push_u32(&mut detach, 0);
    let (_, _, bytes) = harness.submit(
        &gpu_command(cmd::RESOURCE_DETACH_BACKING, 0, 0, &detach),
        4096,
    );
    assert_eq!(response_type(&bytes), resp::OK_NODATA);
    assert!(harness.device.resource(7).unwrap().backings.is_empty());

    let mut unref = Vec::new();
    push_u32(&mut unref, 7);
    push_u32(&mut unref, 0);
    let (_, _, bytes) = harness.submit(
        &gpu_command(cmd::RESOURCE_UNREF, 0, 0, &unref),
        4096,
    );
    assert_eq!(response_type(&bytes), resp::OK_NODATA);
    assert!(harness.device.resource(7).is_none());
    assert_eq!(harness.device.scanout_resource(), None);
    assert_eq!(harness.device.resource_bytes(), 0);
}

#[test]
fn gpu_fence_is_echoed_in_response() {
    let mut harness = GpuHarness::new();
    let fence = 0x0123_4567_89AB_CDEFu64;
    let command = gpu_command(
        cmd::GET_DISPLAY_INFO,
        virtio_gpu::FLAG_FENCE,
        fence,
        &[],
    );
    let (_, _, bytes) = harness.submit(&command, 4096);
    assert_eq!(response_type(&bytes), resp::OK_DISPLAY_INFO);
    assert_eq!(read_u32(&bytes, 4) & virtio_gpu::FLAG_FENCE, virtio_gpu::FLAG_FENCE);
    assert_eq!(read_u64(&bytes, 8), fence);
}

#[test]
fn gpu_rejects_invalid_commands_and_bounds() {
    let mut harness = GpuHarness::new();

    // Unsupported command.
    let (_, _, bytes) = harness.submit(&gpu_command(0x9999, 0, 0, &[]), 4096);
    assert_eq!(response_type(&bytes), resp::ERR_UNSPEC);

    // Short (header-less) command still gets an error response.
    let (_, len, bytes) = harness.submit(&[0x01, 0x00, 0x00], 4096);
    assert_eq!(len, 24);
    assert_eq!(response_type(&bytes), resp::ERR_UNSPEC);

    // Invalid pixel format.
    let mut body = Vec::new();
    for value in [5u32, 99, 16, 16] {
        push_u32(&mut body, value);
    }
    let (_, _, bytes) = harness.submit(
        &gpu_command(cmd::RESOURCE_CREATE_2D, 0, 0, &body),
        4096,
    );
    assert_eq!(response_type(&bytes), resp::ERR_INVALID_PIXEL_FORMAT);

    // Geometry above bounds.
    let mut body = Vec::new();
    for value in [5u32, virtio_gpu::FORMAT_B8G8R8X8_UNORM, 1025, 16] {
        push_u32(&mut body, value);
    }
    let (_, _, bytes) = harness.submit(
        &gpu_command(cmd::RESOURCE_CREATE_2D, 0, 0, &body),
        4096,
    );
    assert_eq!(response_type(&bytes), resp::ERR_INVALID_PARAMETER);

    // Total resource budget (4 MiB): one 1024x768 resource fits, a second
    // one exceeds the cap.
    let mut body = Vec::new();
    for value in [1u32, virtio_gpu::FORMAT_B8G8R8A8_UNORM, 1024, 768] {
        push_u32(&mut body, value);
    }
    let (_, _, bytes) = harness.submit(
        &gpu_command(cmd::RESOURCE_CREATE_2D, 0, 0, &body),
        4096,
    );
    assert_eq!(response_type(&bytes), resp::OK_NODATA);
    let mut body = Vec::new();
    for value in [2u32, virtio_gpu::FORMAT_B8G8R8A8_UNORM, 1024, 768] {
        push_u32(&mut body, value);
    }
    let (_, _, bytes) = harness.submit(
        &gpu_command(cmd::RESOURCE_CREATE_2D, 0, 0, &body),
        4096,
    );
    assert_eq!(response_type(&bytes), resp::ERR_OUT_OF_MEMORY);

    // Too many backing entries.
    let mut attach = Vec::new();
    push_u32(&mut attach, 1);
    push_u32(&mut attach, 65);
    let (_, _, bytes) = harness.submit(
        &gpu_command(cmd::RESOURCE_ATTACH_BACKING, 0, 0, &attach),
        4096,
    );
    assert_eq!(response_type(&bytes), resp::ERR_INVALID_PARAMETER);

    // Truncated attach body.
    let mut attach = Vec::new();
    push_u32(&mut attach, 1);
    push_u32(&mut attach, 1);
    let (_, _, bytes) = harness.submit(
        &gpu_command(cmd::RESOURCE_ATTACH_BACKING, 0, 0, &attach),
        4096,
    );
    assert_eq!(response_type(&bytes), resp::ERR_UNSPEC);

    // Transfer unknown resource / outside resource bounds.
    let mut transfer = Vec::new();
    gpu_rect(&mut transfer, 0, 0, 1, 1);
    push_u64(&mut transfer, 0);
    push_u32(&mut transfer, 99);
    push_u32(&mut transfer, 0);
    let (_, _, bytes) = harness.submit(
        &gpu_command(cmd::TRANSFER_TO_HOST_2D, 0, 0, &transfer),
        4096,
    );
    assert_eq!(response_type(&bytes), resp::ERR_INVALID_RESOURCE_ID);

    let mut body = Vec::new();
    for value in [8u32, virtio_gpu::FORMAT_B8G8R8A8_UNORM, 16, 16] {
        push_u32(&mut body, value);
    }
    let (_, _, bytes) = harness.submit(
        &gpu_command(cmd::RESOURCE_CREATE_2D, 0, 0, &body),
        4096,
    );
    assert_eq!(response_type(&bytes), resp::OK_NODATA);
    let mut transfer = Vec::new();
    gpu_rect(&mut transfer, 10, 10, 10, 10);
    push_u64(&mut transfer, 0);
    push_u32(&mut transfer, 8);
    push_u32(&mut transfer, 0);
    let (_, _, bytes) = harness.submit(
        &gpu_command(cmd::TRANSFER_TO_HOST_2D, 0, 0, &transfer),
        4096,
    );
    assert_eq!(response_type(&bytes), resp::ERR_INVALID_PARAMETER);

    // Flush unknown resource.
    let mut flush = Vec::new();
    push_u32(&mut flush, 99);
    push_u32(&mut flush, 0);
    gpu_rect(&mut flush, 0, 0, 1, 1);
    let (_, _, bytes) = harness.submit(
        &gpu_command(cmd::RESOURCE_FLUSH, 0, 0, &flush),
        4096,
    );
    assert_eq!(response_type(&bytes), resp::ERR_INVALID_RESOURCE_ID);

    // Invalid scanout id.
    let mut set_scanout = Vec::new();
    gpu_rect(&mut set_scanout, 0, 0, 16, 16);
    push_u32(&mut set_scanout, 1);
    push_u32(&mut set_scanout, 0);
    let (_, _, bytes) = harness.submit(
        &gpu_command(cmd::SET_SCANOUT, 0, 0, &set_scanout),
        4096,
    );
    assert_eq!(response_type(&bytes), resp::ERR_INVALID_SCANOUT_ID);
}

#[test]
fn gpu_pending_transfer_and_flush_queues_are_bounded() {
    let mut harness = GpuHarness::new();
    let mut create = Vec::new();
    for value in [4u32, virtio_gpu::FORMAT_B8G8R8A8_UNORM, 8, 8] {
        push_u32(&mut create, value);
    }
    let (_, _, bytes) = harness.submit(
        &gpu_command(cmd::RESOURCE_CREATE_2D, 0, 0, &create),
        4096,
    );
    assert_eq!(response_type(&bytes), resp::OK_NODATA);

    let mut transfer = Vec::new();
    gpu_rect(&mut transfer, 0, 0, 1, 1);
    push_u64(&mut transfer, 0);
    push_u32(&mut transfer, 4);
    push_u32(&mut transfer, 0);
    let transfer_cmd = gpu_command(cmd::TRANSFER_TO_HOST_2D, 0, 0, &transfer);
    for _ in 0..virtio_gpu::MAX_PENDING_TRANSFERS {
        let (_, _, bytes) = harness.submit(&transfer_cmd, 4096);
        assert_eq!(response_type(&bytes), resp::OK_NODATA);
    }
    let (_, _, bytes) = harness.submit(&transfer_cmd, 4096);
    assert_eq!(response_type(&bytes), resp::ERR_UNSPEC);
    assert_eq!(
        harness.device.pending_transfers().len(),
        virtio_gpu::MAX_PENDING_TRANSFERS
    );

    let mut flush = Vec::new();
    push_u32(&mut flush, 4);
    push_u32(&mut flush, 0);
    gpu_rect(&mut flush, 0, 0, 1, 1);
    let flush_cmd = gpu_command(cmd::RESOURCE_FLUSH, 0, 0, &flush);
    for _ in 0..virtio_gpu::MAX_PENDING_FLUSHES {
        let (_, _, bytes) = harness.submit(&flush_cmd, 4096);
        assert_eq!(response_type(&bytes), resp::OK_NODATA);
    }
    let (_, _, bytes) = harness.submit(&flush_cmd, 4096);
    assert_eq!(response_type(&bytes), resp::ERR_UNSPEC);
    assert_eq!(
        harness.device.pending_flushes().len(),
        virtio_gpu::MAX_PENDING_FLUSHES
    );
}

// ---------------------------------------------------------------------------
// virtio-input
// ---------------------------------------------------------------------------

fn setup_queue_input(memory: &mut Memory, device: &mut VirtioInput, queue: u32, desc: u64, avail: u64, used: u64) {
    device.write(reg::QUEUE_SEL, queue, memory);
    device.write(reg::QUEUE_NUM, u32::from(QUEUE_SIZE), memory);
    device.write(reg::QUEUE_DESC_LOW, desc as u32, memory);
    device.write(reg::QUEUE_DESC_HIGH, 0, memory);
    device.write(reg::QUEUE_AVAIL_LOW, avail as u32, memory);
    device.write(reg::QUEUE_AVAIL_HIGH, 0, memory);
    device.write(reg::QUEUE_USED_LOW, used as u32, memory);
    device.write(reg::QUEUE_USED_HIGH, 0, memory);
    device.write(reg::QUEUE_READY, 1, memory);
}

struct InputHarness {
    memory: Memory,
    device: VirtioInput,
    used: u16,
    status_used: u16,
}

impl InputHarness {
    fn new(device: VirtioInput) -> Self {
        let mut memory = Memory::new();
        let mut device = device;
        setup_queue_input(&mut memory, &mut device, virtio_input::QUEUE_EVENT, DESC, AVAIL, USED);
        setup_queue_input(
            &mut memory,
            &mut device,
            virtio_input::QUEUE_STATUS,
            STATUS_DESC,
            STATUS_AVAIL,
            STATUS_USED,
        );
        device.write(
            reg::STATUS,
            virtio_input::status::ACKNOWLEDGE
                | virtio_input::status::DRIVER
                | virtio_input::status::FEATURES_OK
                | virtio_input::status::DRIVER_OK,
            &mut memory,
        );
        Self {
            memory,
            device,
            used: 0,
            status_used: 0,
        }
    }

    fn publish_at(
        &mut self,
        queue: u32,
        desc: u64,
        avail: u64,
        used: u64,
        gpa: u64,
        len: u32,
        is_status: bool,
    ) -> Option<(u32, u32)> {
        write_desc(
            &mut self.memory,
            desc,
            0,
            Descriptor {
                addr: gpa,
                len,
                flags: DESC_F_WRITE,
                next: 0,
            },
        );
        publish_avail(&mut self.memory, avail, 0);
        self.device.write(reg::QUEUE_NOTIFY, queue, &mut self.memory);
        let produced = self.memory.read_u16(used + 2).unwrap();
        let expected = if is_status {
            self.status_used
        } else {
            self.used
        };
        if produced == expected {
            return None;
        }
        let entry = used_entry_at(&self.memory, used, expected % QUEUE_SIZE);
        if is_status {
            self.status_used = self.status_used.wrapping_add(1);
        } else {
            self.used = self.used.wrapping_add(1);
        }
        Some(entry)
    }

    fn publish_event(&mut self, gpa: u64, len: u32) -> Option<(u32, u32)> {
        self.publish_at(
            virtio_input::QUEUE_EVENT,
            DESC,
            AVAIL,
            USED,
            gpa,
            len,
            false,
        )
    }

    fn publish_status(&mut self, gpa: u64, len: u32) -> Option<(u32, u32)> {
        self.publish_at(
            virtio_input::QUEUE_STATUS,
            STATUS_DESC,
            STATUS_AVAIL,
            STATUS_USED,
            gpa,
            len,
            true,
        )
    }
}

#[test]
fn input_transport_identity_and_features() {
    let mut memory = Memory::new();
    let device = VirtioInput::new_keyboard();
    assert_eq!(device.read(reg::MAGIC), virtio_input::MAGIC);
    assert_eq!(device.read(reg::VERSION), virtio_input::VERSION);
    assert_eq!(device.read(reg::DEVICE_ID), 18);
    assert_eq!(device.read(reg::QUEUE_NUM_MAX), u32::from(virtio_input::QUEUE_NUM_MAX));
    assert_eq!(device.read(reg::DEVICE_FEATURES), 0);
    let _ = &mut memory;
}

#[test]
fn input_keyboard_config_exposes_key_bits() {
    let mut memory = Memory::new();
    let mut device = VirtioInput::new_keyboard();
    assert_eq!(device.name(), "s9vm keyboard");
    device.write(reg::CONFIG, u32::from(cfg::ID_NAME), &mut memory);
    assert_eq!(device.config_byte(0), cfg::ID_NAME);
    assert_eq!(device.config_byte(2), device.name().len() as u8);
    assert_eq!(device.config_byte(8), b's');

    device.write(reg::CONFIG, u32::from(cfg::EV_BITS), &mut memory);
    device.write(reg::CONFIG + 1, u32::from(virtio_input::EV_KEY), &mut memory);
    assert_eq!(device.config_byte(2), 128);
    let a_byte = device.config_byte(8 + u32::from(virtio_input::KEY_A) / 8);
    assert_ne!(a_byte & (1u8 << (virtio_input::KEY_A % 8)), 0);
    let enter_byte = device.config_byte(8 + u32::from(virtio_input::KEY_ENTER) / 8);
    assert_ne!(
        enter_byte & (1u8 << (virtio_input::KEY_ENTER % 8)),
        0
    );
    let z_byte = device.config_byte(8 + u32::from(virtio_input::KEY_Z) / 8);
    assert_ne!(z_byte & (1u8 << (virtio_input::KEY_Z % 8)), 0);

    // Keyboard has no absolute axes.
    device.write(reg::CONFIG + 1, u32::from(virtio_input::EV_ABS), &mut memory);
    assert_eq!(device.config_byte(2), 0);

    // Device ids.
    device.write(reg::CONFIG, u32::from(cfg::ID_DEVIDS), &mut memory);
    assert_eq!(device.config_byte(2), 8);
    assert_eq!(device.config_byte(8 + 4), 1); // product low byte
    assert_eq!(device.config_byte(8 + 5), 0);
}

#[test]
fn input_tablet_config_has_direct_prop_abs_bits_and_absinfo() {
    let mut memory = Memory::new();
    let mut device = VirtioInput::new_tablet();
    device.write(reg::CONFIG, u32::from(cfg::PROP_BITS), &mut memory);
    assert_eq!(device.config_byte(2), 1);
    assert_eq!(
        device.config_byte(8),
        1u8 << virtio_input::prop::DIRECT
    );

    device.write(reg::CONFIG, u32::from(cfg::EV_BITS), &mut memory);
    device.write(reg::CONFIG + 1, u32::from(virtio_input::EV_ABS), &mut memory);
    assert_eq!(device.config_byte(2), 128);
    let abs_byte = device.config_byte(8);
    assert_ne!(abs_byte & (1u8 << virtio_input::ABS_X), 0);
    assert_ne!(abs_byte & (1u8 << virtio_input::ABS_Y), 0);

    device.write(reg::CONFIG, u32::from(cfg::ABS_INFO), &mut memory);
    device.write(reg::CONFIG + 1, u32::from(virtio_input::ABS_X), &mut memory);
    assert_eq!(device.config_byte(2), 20);
    let max = u32::from_le_bytes([
        device.config_byte(12),
        device.config_byte(13),
        device.config_byte(14),
        device.config_byte(15),
    ]);
    assert_eq!(max, virtio_input::ABS_MAX);

    // Relative axes are unsupported on a tablet.
    device.write(reg::CONFIG, u32::from(cfg::EV_BITS), &mut memory);
    device.write(reg::CONFIG + 1, u32::from(virtio_input::EV_REL), &mut memory);
    assert_eq!(device.config_byte(2), 0);
}

#[test]
fn input_mouse_config_uses_pointer_prop_and_rel_bits() {
    let mut memory = Memory::new();
    let mut device = VirtioInput::new_mouse();
    device.write(reg::CONFIG, u32::from(cfg::PROP_BITS), &mut memory);
    assert_eq!(
        device.config_byte(8),
        1u8 << virtio_input::prop::POINTER
    );
    device.write(reg::CONFIG, u32::from(cfg::EV_BITS), &mut memory);
    device.write(reg::CONFIG + 1, u32::from(virtio_input::EV_REL), &mut memory);
    assert_eq!(device.config_byte(2), 128);
    assert_ne!(device.config_byte(8) & 1, 0); // REL_X
    assert_ne!(device.config_byte(8) & 2, 0); // REL_Y
}

#[test]
fn input_delivers_events_into_device_writable_buffers() {
    let mut harness = InputHarness::new(VirtioInput::new_keyboard());
    harness
        .device
        .push_event(virtio_input::EV_KEY, virtio_input::KEY_A, 1);
    assert_eq!(harness.device.pending_events(), 1);

    let buffer = BUFFERS;
    let entry = harness.publish_event(buffer, 64).expect("used entry");
    assert_eq!(entry, (0, 8));
    assert_eq!(harness.device.pending_events(), 0);
    assert_eq!(harness.device.delivered_events(), 1);
    let bytes: [u8; 8] = harness.memory.read_bytes(buffer, 8).try_into().unwrap();
    let event = virtio_input::VirtioInputEvent::decode(bytes);
    assert_eq!(event.kind, virtio_input::EV_KEY);
    assert_eq!(event.code, virtio_input::KEY_A);
    assert_eq!(event.value, 1);

    // A buffer with room for one event only takes one of two queued events.
    harness
        .device
        .push_event(virtio_input::EV_KEY, virtio_input::KEY_A, 1);
    harness
        .device
        .push_event(virtio_input::EV_KEY, virtio_input::KEY_A, 0);
    let entry = harness.publish_event(buffer, 8).expect("used entry");
    assert_eq!(entry, (0, 8));
    assert_eq!(harness.device.pending_events(), 1);
    let entry = harness.publish_event(buffer, 64).expect("used entry");
    assert_eq!(entry, (0, 8));
    assert_eq!(harness.device.pending_events(), 0);
}

#[test]
fn input_buffer_is_held_when_no_event_is_pending() {
    let mut harness = InputHarness::new(VirtioInput::new_keyboard());
    let buffer = BUFFERS;
    // The device advertises no completion while the event queue is empty;
    // the buffer stays published in the available ring.
    assert_eq!(harness.publish_event(buffer, 64), None);
    harness
        .device
        .push_event(virtio_input::EV_ABS, virtio_input::ABS_X, -12);
    let entry = harness.publish_event(buffer, 64).expect("used entry");
    assert_eq!(entry, (0, 8));
    let bytes: [u8; 8] = harness.memory.read_bytes(buffer, 8).try_into().unwrap();
    let event = virtio_input::VirtioInputEvent::decode(bytes);
    assert_eq!(event.kind, virtio_input::EV_ABS);
    assert_eq!(event.code, virtio_input::ABS_X);
    assert_eq!(event.value as i32, -12);
}

#[test]
fn input_event_queue_is_bounded_and_drops_oldest() {
    let mut harness = InputHarness::new(VirtioInput::new_keyboard());
    for i in 0..(virtio_input::EVENT_CAPACITY as i32 + 1) {
        harness
            .device
            .push_event(virtio_input::EV_KEY, virtio_input::KEY_A, i);
    }
    assert_eq!(harness.device.pending_events(), virtio_input::EVENT_CAPACITY);
    assert_eq!(harness.device.dropped_events(), 1);

    let buffer = BUFFERS;
    let capacity = (virtio_input::EVENT_CAPACITY * 8) as u32;
    let entry = harness.publish_event(buffer, capacity).expect("used entry");
    assert_eq!(entry.1, capacity);
    assert_eq!(harness.device.pending_events(), 0);
    assert_eq!(
        harness.device.delivered_events(),
        virtio_input::EVENT_CAPACITY as u64
    );
    let first: [u8; 8] = harness.memory.read_bytes(buffer, 8).try_into().unwrap();
    assert_eq!(virtio_input::VirtioInputEvent::decode(first).value, 1);
    let last_offset = capacity as usize - 8;
    let last: [u8; 8] = harness
        .memory
        .read_bytes(buffer + last_offset as u64, 8)
        .try_into()
        .unwrap();
    assert_eq!(
        virtio_input::VirtioInputEvent::decode(last).value,
        virtio_input::EVENT_CAPACITY as u32
    );
}

#[test]
fn input_status_queue_is_completed_empty() {
    let mut harness = InputHarness::new(VirtioInput::new_mouse());
    let buffer = BUFFERS;
    let entry = harness.publish_status(buffer, 16).expect("status used entry");
    assert_eq!(entry, (0, 0));
    assert_eq!(harness.device.pending_events(), 0);
}

#[test]
fn vbe_snapshot_roundtrips_and_rejects_bad_length_or_enable() {
    let mut device = Vbe::default();
    vbe_write(&mut device, index::XRES, 640);
    vbe_write(&mut device, index::YRES, 480);
    vbe_write(&mut device, index::BPP, 16);
    vbe_write(&mut device, index::VIRT_WIDTH, 800);
    vbe_write(&mut device, index::VIRT_HEIGHT, 600);
    vbe_write(&mut device, index::X_OFFSET, 16);
    vbe_write(&mut device, index::Y_OFFSET, 8);
    vbe_write(&mut device, index::ENABLE, enable::ENABLED | enable::LFB);
    let snapshot = device.snapshot_state();
    assert_eq!(snapshot.len(), 18);
    let mut restored = Vbe::default();
    assert!(restored.restore_state(&snapshot));
    assert_eq!(restored, device);
    assert!(!restored.restore_state(&snapshot[..snapshot.len() - 1]));
    let mut forged = snapshot.clone();
    forged[16] = 0xFF;
    assert!(!restored.restore_state(&forged));
}

#[test]
fn ps2_mouse_snapshot_roundtrips_flags_and_output_queue() {
    let mut mouse = Ps2Mouse::new();
    mouse.write_command(0xA8);
    mouse.write_command(0x60);
    mouse.write_data(0x02);
    mouse.write_command(0xD4);
    mouse.write_data(0xF4);
    assert!(mouse.push_state(5, -3, 0x01));
    let snapshot = mouse.snapshot_state();
    let mut restored = Ps2Mouse::new();
    assert!(restored.restore_state(&snapshot));
    assert_eq!(restored.snapshot_state(), snapshot);
    assert_eq!(restored.config(), 0x02);
    assert!(restored.aux_enabled());
    assert!(restored.reporting());
    assert_eq!(restored.pending_bytes(), mouse.pending_bytes());
    assert_eq!(restored.irq_pending(), mouse.irq_pending());
    assert!(restored.has_data());
    assert!(!restored.restore_state(&snapshot[..snapshot.len() - 1]));
    let mut forged_len = snapshot.clone();
    forged_len[7] = 65;
    assert!(!restored.restore_state(&forged_len));
    let mut forged_aux = snapshot.clone();
    let last = forged_aux.len() - 1;
    forged_aux[last] = 2;
    assert!(!restored.restore_state(&forged_aux));
}

#[test]
fn gpu_snapshot_roundtrips_resources_pending_work_and_queues() {
    let mut harness = GpuHarness::new();
    assert!(harness.device.set_scanout_size(640, 480));
    harness.device.raise_config_event(0x3);

    let mut create = Vec::new();
    push_u32(&mut create, 7);
    push_u32(&mut create, virtio_gpu::FORMAT_B8G8R8A8_UNORM);
    push_u32(&mut create, 64);
    push_u32(&mut create, 48);
    let (_, _, bytes) = harness.submit(
        &gpu_command(cmd::RESOURCE_CREATE_2D, 0, 0, &create),
        4096,
    );
    assert_eq!(response_type(&bytes), resp::OK_NODATA);

    let mut attach = Vec::new();
    push_u32(&mut attach, 7);
    push_u32(&mut attach, 1);
    push_u64(&mut attach, 0x1_0000);
    push_u32(&mut attach, 64 * 48 * 4);
    push_u32(&mut attach, 0);
    let (_, _, bytes) = harness.submit(
        &gpu_command(cmd::RESOURCE_ATTACH_BACKING, 0, 0, &attach),
        4096,
    );
    assert_eq!(response_type(&bytes), resp::OK_NODATA);

    let mut transfer = Vec::new();
    gpu_rect(&mut transfer, 0, 0, 64, 48);
    push_u64(&mut transfer, 0);
    push_u32(&mut transfer, 7);
    push_u32(&mut transfer, 0);
    let (_, _, bytes) = harness.submit(
        &gpu_command(cmd::TRANSFER_TO_HOST_2D, 0, 0, &transfer),
        4096,
    );
    assert_eq!(response_type(&bytes), resp::OK_NODATA);

    let mut flush = Vec::new();
    push_u32(&mut flush, 7);
    push_u32(&mut flush, 0);
    gpu_rect(&mut flush, 1, 2, 10, 10);
    let (_, _, bytes) = harness.submit(
        &gpu_command(cmd::RESOURCE_FLUSH, 0, 0, &flush),
        4096,
    );
    assert_eq!(response_type(&bytes), resp::OK_NODATA);

    let mut set_scanout = Vec::new();
    gpu_rect(&mut set_scanout, 0, 0, 64, 48);
    push_u32(&mut set_scanout, 0);
    push_u32(&mut set_scanout, 7);
    let (_, _, bytes) = harness.submit(
        &gpu_command(cmd::SET_SCANOUT, 0, 0, &set_scanout),
        4096,
    );
    assert_eq!(response_type(&bytes), resp::OK_NODATA);

    let snapshot = harness.device.snapshot_state();
    let mut restored = VirtioGpu::new();
    assert!(restored.restore_state(&snapshot));
    assert_eq!(restored.snapshot_state(), snapshot);
    assert_eq!(restored.scanout_size(), (640, 480));
    assert_eq!(restored.scanout_resource(), Some(7));
    assert_eq!(restored.resource_bytes(), 64 * 48 * 4);
    assert_eq!(restored.resources().len(), 1);
    assert_eq!(restored.resource(7).unwrap().backings.len(), 1);
    assert_eq!(restored.pending_transfers().len(), 1);
    assert_eq!(restored.pending_flushes().len(), 1);
    assert!(restored.control_ready());
    assert!(restored.cursor_ready());
    assert_eq!(restored.events_read(), 0x3);

    assert!(!restored.restore_state(&snapshot[..snapshot.len() - 1]));
    assert!(!restored.restore_state(&[]));
    let mut forged_count = snapshot.clone();
    forged_count[137..141].copy_from_slice(&17u32.to_le_bytes());
    assert!(!restored.restore_state(&forged_count));
    let mut bad_num = snapshot.clone();
    bad_num[54..56].copy_from_slice(&3u16.to_le_bytes());
    assert!(!restored.restore_state(&bad_num));
    let mut bad_cursors = snapshot.clone();
    bad_cursors[81..83].copy_from_slice(&0u16.to_le_bytes());
    bad_cursors[83..85].copy_from_slice(&1u16.to_le_bytes());
    assert!(!restored.restore_state(&bad_cursors));
}

#[test]
fn input_snapshot_roundtrips_keyboard_and_tablet_events() {
    let mut harness = InputHarness::new(VirtioInput::new_tablet());
    harness
        .device
        .write(reg::CONFIG, u32::from(cfg::EV_BITS), &mut harness.memory);
    harness
        .device
        .write(reg::CONFIG + 1, u32::from(virtio_input::EV_ABS), &mut harness.memory);
    harness
        .device
        .push_event(virtio_input::EV_ABS, virtio_input::ABS_X, 1234);
    harness
        .device
        .push_event(virtio_input::EV_KEY, virtio_input::BTN_LEFT, 1);
    let snapshot = harness.device.snapshot_state();
    let mut restored = VirtioInput::new_tablet();
    assert!(restored.restore_state(&snapshot));
    assert_eq!(restored.snapshot_state(), snapshot);
    assert_eq!(restored.pending_events(), 2);
    assert_eq!(restored.delivered_events(), harness.device.delivered_events());
    assert_eq!(restored.status(), harness.device.status());
    assert!(restored.event_queue_ready());
    assert!(restored.status_queue_ready());
    assert_eq!(restored.config_byte(0), cfg::EV_BITS);
    assert!(!VirtioInput::new_keyboard().restore_state(&snapshot));
    assert!(!restored.restore_state(&snapshot[..snapshot.len() - 1]));
    assert!(!restored.restore_state(&[]));

    let mut keyboard = InputHarness::new(VirtioInput::new_keyboard());
    keyboard
        .device
        .push_event(virtio_input::EV_KEY, virtio_input::KEY_A, 1);
    let snapshot = keyboard.device.snapshot_state();
    let mut restored_keyboard = VirtioInput::new_keyboard();
    assert!(restored_keyboard.restore_state(&snapshot));
    assert_eq!(restored_keyboard.snapshot_state(), snapshot);
    assert_eq!(restored_keyboard.pending_events(), 1);
}

// Keep unused import warning away for cfg/rect helper if trim changes.
#[allow(dead_code)]
fn _unused_marker() {}

#[test]
fn gpu_snapshot_restores_queue_cursors_and_continues_control() {
    let mut harness = GpuHarness::new();
    let command = gpu_command(cmd::GET_DISPLAY_INFO, 0, 0, &[]);
    let (_, _, bytes) = harness.submit(&command, 4096);
    assert_eq!(response_type(&bytes), resp::OK_DISPLAY_INFO);

    let snapshot = harness.device.snapshot_state();
    let mut restored = VirtioGpu::new();
    assert!(restored.restore_state(&snapshot));
    assert_eq!(restored.snapshot_state(), snapshot);
    assert_eq!(restored.status(), harness.device.status());
    assert_eq!(restored.interrupt_status(), harness.device.interrupt_status());
    assert!(restored.control_ready());
    assert!(restored.cursor_ready());

    let mut continuation = GpuHarness {
        memory: harness.memory,
        device: restored,
        avail: harness.avail,
        used: harness.used,
    };
    let (_, _, bytes) = continuation.submit(&command, 4096);
    assert_eq!(response_type(&bytes), resp::OK_DISPLAY_INFO);
}

#[test]
fn input_snapshot_restores_queue_cursors_and_continues_events() {
    let mut harness = InputHarness::new(VirtioInput::new_tablet());
    harness
        .device
        .push_event(virtio_input::EV_ABS, virtio_input::ABS_X, 11);
    harness
        .device
        .push_event(virtio_input::EV_ABS, virtio_input::ABS_X, 22);
    assert!(harness.publish_event(BUFFERS, 8).is_some());
    assert_eq!(harness.device.pending_events(), 1);
    let first: [u8; 8] = harness.memory.read_bytes(BUFFERS, 8).try_into().unwrap();
    assert_eq!(virtio_input::VirtioInputEvent::decode(first).value, 11);

    let snapshot = harness.device.snapshot_state();
    let mut restored = VirtioInput::new_tablet();
    assert!(restored.restore_state(&snapshot));
    assert_eq!(restored.snapshot_state(), snapshot);
    assert_eq!(restored.status(), harness.device.status());
    assert!(restored.event_queue_ready());
    assert!(restored.status_queue_ready());
    assert_eq!(restored.pending_events(), 1);

    let mut continuation = InputHarness {
        memory: harness.memory,
        device: restored,
        used: harness.used,
        status_used: harness.status_used,
    };
    assert!(continuation.publish_event(BUFFERS + 8, 8).is_some());
    assert_eq!(continuation.device.pending_events(), 0);
    let second: [u8; 8] = continuation
        .memory
        .read_bytes(BUFFERS + 8, 8)
        .try_into()
        .unwrap();
    assert_eq!(virtio_input::VirtioInputEvent::decode(second).value, 22);
    assert_eq!(continuation.memory.read_u16(USED + 2), Some(2));
}
