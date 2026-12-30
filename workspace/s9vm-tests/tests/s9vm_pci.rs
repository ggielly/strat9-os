//! L2: s9vm PCI host bridge, BARs, routing and virtio modern transport.

extern crate alloc;

#[path = "../../kernel/src/s9vm/pci.rs"]
#[allow(dead_code)] // The host test exercises a subset of the device-facing API.
mod pci;

use alloc::vec::Vec;
use pci::{
    class_code, command, common_reg, config as cfg, status, virtio_cfg_type, virtio_device_type,
    virtio_features, virtio_status, Bar, BarKind, Capability, ConfigAddress, PciAddress, PciError,
    PciFunction, PciHostBridge, CONFIG_ADDRESS, CONFIG_ADDRESS_ENABLE, CONFIG_DATA,
    HOST_BRIDGE_DEVICE_ID, HOST_BRIDGE_VENDOR_ID, VIRTIO_BAR_SIZE, VIRTIO_MODERN_DEVICE_ID_BASE,
    VIRTIO_VENDOR_ID,
};

fn bridge() -> PciHostBridge {
    PciHostBridge::new()
}

fn virtio_bridge(device_type: u8) -> (PciHostBridge, PciAddress) {
    let mut bridge = PciHostBridge::new();
    let address = bridge
        .add_virtio(3, device_type)
        .expect("virtio function fits");
    (bridge, address)
}

/// Programs the 64-bit BAR 0 of a virtio function at `base` (32 KiB aligned).
fn program_bar(bridge: &mut PciHostBridge, address: PciAddress, base: u64) {
    assert!(bridge.config_write(address, cfg::BAR0, 4, base as u32));
    assert!(bridge.config_write(address, cfg::BAR1, 4, (base >> 32) as u32));
}

fn generic_function(slot: u8, function: u8) -> PciFunction {
    PciFunction::new(
        PciAddress::bus0(slot, function).expect("valid address"),
        0x1234,
        0x5678,
        0x020000,
    )
}

#[test]
fn config_mechanism_constants_and_cam_roundtrip() {
    assert_eq!(CONFIG_ADDRESS, 0xCF8);
    assert_eq!(CONFIG_DATA, 0xCFC);
    assert_eq!(CONFIG_ADDRESS_ENABLE, 1 << 31);
    let address = PciAddress::bus0(3, 2).unwrap();
    let raw = ConfigAddress::raw(address, 0x18);
    let decoded = ConfigAddress::decode(raw).expect("enabled address decodes");
    assert_eq!(decoded.address, address);
    assert_eq!(decoded.offset, 0x18);
    assert_eq!(decoded.encode(), raw);
}

#[test]
fn cam_requires_the_enable_bit() {
    let raw = ConfigAddress::raw(PciAddress::bus0(1, 0).unwrap(), 0x00);
    assert!(ConfigAddress::decode(raw & !CONFIG_ADDRESS_ENABLE).is_none());
    assert!(ConfigAddress::decode(raw).is_some());
}

#[test]
fn host_bridge_is_enumerable() {
    let bridge = bridge();
    let devices = bridge.enumerate();
    assert_eq!(devices.len(), 1);
    let host = devices[0];
    assert_eq!(host.address, PciAddress::bus0(0, 0).unwrap());
    assert_eq!(host.vendor_id, HOST_BRIDGE_VENDOR_ID);
    assert_eq!(host.device_id, HOST_BRIDGE_DEVICE_ID);
    assert_eq!(host.class_code, class_code::HOST_BRIDGE);
    assert_eq!(host.header_type & 0x7F, 0);
}

#[test]
fn config_read_merges_byte_lanes() {
    let bridge = bridge();
    let host = PciAddress::bus0(0, 0).unwrap();
    assert_eq!(
        bridge.config_read(host, cfg::VENDOR_ID, 4),
        Some(0x1237_8086)
    );
    assert_eq!(bridge.config_read(host, cfg::VENDOR_ID, 2), Some(0x8086));
    assert_eq!(bridge.config_read(host, cfg::DEVICE_ID, 2), Some(0x1237));
    assert_eq!(bridge.config_read(host, cfg::VENDOR_ID, 1), Some(0x86));
    assert_eq!(bridge.config_read(host, cfg::VENDOR_ID + 1, 1), Some(0x80));
}

#[test]
fn config_read_of_absent_device_is_none() {
    let bridge = bridge();
    let absent = PciAddress::bus0(9, 0).unwrap();
    assert_eq!(bridge.config_read(absent, 0, 4), None);
}

#[test]
fn config_out_of_bounds_is_rejected() {
    let mut bridge = bridge();
    let host = PciAddress::bus0(0, 0).unwrap();
    assert_eq!(bridge.config_read(host, 0x100, 4), None);
    assert!(!bridge.config_write(host, 0x100, 4, 0));
}

#[test]
fn vendor_and_device_ids_are_read_only() {
    let mut bridge = bridge();
    let host = PciAddress::bus0(0, 0).unwrap();
    assert!(!bridge.config_write(host, cfg::VENDOR_ID, 2, 0));
    assert_eq!(bridge.config_read(host, cfg::VENDOR_ID, 2), Some(0x8086));
}

#[test]
fn command_register_is_read_write() {
    let mut bridge = bridge();
    let host = PciAddress::bus0(0, 0).unwrap();
    assert!(bridge.config_write(
        host,
        cfg::COMMAND,
        2,
        u32::from(command::MEMORY_SPACE | command::BUS_MASTER)
    ));
    assert_eq!(
        bridge.config_read(host, cfg::COMMAND, 2),
        Some(u32::from(command::MEMORY_SPACE | command::BUS_MASTER))
    );
}

#[test]
fn status_capability_bit_is_not_w1c_cleared() {
    let (mut bridge, address) = virtio_bridge(virtio_device_type::CONSOLE);
    assert_ne!(
        bridge.config_read(address, cfg::STATUS, 2).unwrap() & u32::from(status::CAPABILITIES),
        0
    );
    assert!(bridge.config_write(address, cfg::STATUS, 2, 0xFFFF));
    assert_ne!(
        bridge.config_read(address, cfg::STATUS, 2).unwrap() & u32::from(status::CAPABILITIES),
        0
    );
}

#[test]
fn io_config_address_port_round_trips() {
    let mut bridge = bridge();
    let address = PciAddress::bus0(4, 1).unwrap();
    let raw = ConfigAddress::raw(address, 0x20);
    assert!(bridge.io_write(CONFIG_ADDRESS, 4, raw));
    assert_eq!(bridge.io_read(CONFIG_ADDRESS, 4), Some(raw));
    assert_eq!(bridge.config_address(), raw);
}

#[test]
fn io_config_data_reads_the_selected_function() {
    let (mut bridge, address) = virtio_bridge(virtio_device_type::CONSOLE);
    let raw = ConfigAddress::raw(address, cfg::VENDOR_ID);
    assert!(bridge.io_write(CONFIG_ADDRESS, 4, raw));
    assert_eq!(
        bridge.io_read(CONFIG_DATA, 4),
        Some(u32::from(VIRTIO_VENDOR_ID) | (u32::from(VIRTIO_MODERN_DEVICE_ID_BASE + 3) << 16))
    );
    assert_eq!(bridge.io_read(CONFIG_DATA, 2), Some(0x1AF4));
    assert_eq!(bridge.io_read(CONFIG_DATA + 2, 2), Some(0x1043));
}

#[test]
fn io_config_data_byte_writes_merge() {
    let mut bridge = bridge();
    let host = PciAddress::bus0(0, 0).unwrap();
    let raw = ConfigAddress::raw(host, cfg::COMMAND);
    assert!(bridge.io_write(CONFIG_ADDRESS, 4, raw));
    assert!(bridge.io_write(CONFIG_DATA, 1, 0x03));
    assert_eq!(bridge.config_read(host, cfg::COMMAND, 2), Some(3));
    assert!(bridge.io_write(CONFIG_DATA + 1, 1, 0x00));
    assert_eq!(bridge.config_read(host, cfg::COMMAND, 2), Some(3));
}

#[test]
fn io_config_data_without_enable_returns_all_ones() {
    let mut bridge = bridge();
    let host = PciAddress::bus0(0, 0).unwrap();
    let raw = ConfigAddress::raw(host, 0) & !CONFIG_ADDRESS_ENABLE;
    assert!(bridge.io_write(CONFIG_ADDRESS, 4, raw));
    assert_eq!(bridge.io_read(CONFIG_DATA, 4), Some(0xFFFF_FFFF));
    assert_eq!(bridge.io_read(CONFIG_DATA + 1, 2), Some(0xFFFF));
}

#[test]
fn io_ports_outside_the_config_window_are_ignored() {
    let mut bridge = bridge();
    assert_eq!(bridge.io_read(0x80, 1), None);
    assert!(!bridge.io_write(0x80, 1, 0));
    assert_eq!(bridge.io_read(CONFIG_DATA + 2, 4), None);
}

#[test]
fn config_on_bus_one_is_absent() {
    let mut bridge = bridge();
    let bus1 = PciAddress::new(1, 0, 0).unwrap();
    assert!(!bus1.is_modelled());
    assert_eq!(bridge.config_read(bus1, 0, 4), None);
    assert!(!bridge.config_write(bus1, 0, 4, 0));
    assert!(bridge.io_write(CONFIG_ADDRESS, 4, ConfigAddress::raw(bus1, 0)));
    assert_eq!(bridge.io_read(CONFIG_DATA, 4), Some(0xFFFF_FFFF));
}

#[test]
fn bar32_probe_returns_the_size_mask() {
    let mut bridge = bridge();
    let address = PciAddress::bus0(2, 0).unwrap();
    let mut function = generic_function(2, 0);
    function
        .add_memory_bar(0, 0x1000, BarKind::Memory32, false)
        .unwrap();
    bridge.add_function(function).unwrap();
    assert!(bridge.config_write(address, cfg::BAR0, 4, 0xFFFF_FFFF));
    assert_eq!(bridge.config_read(address, cfg::BAR0, 4), Some(0xFFFF_F000));
}

#[test]
fn bar32_remap_is_visible_in_the_memory_map() {
    let mut bridge = bridge();
    let address = PciAddress::bus0(2, 0).unwrap();
    let mut function = generic_function(2, 0);
    function
        .add_memory_bar(0, 0x1000, BarKind::Memory32, false)
        .unwrap();
    bridge.add_function(function).unwrap();
    assert!(bridge.config_write(address, cfg::BAR0, 4, 0x0000_2000));
    assert_eq!(bridge.config_read(address, cfg::BAR0, 4), Some(0x0000_2000));
    let window = bridge
        .memory_map()
        .find(0x2000)
        .expect("programmed BAR window");
    assert_eq!(window.base, 0x2000);
    assert_eq!(window.size, 0x1000);
    assert_eq!(window.address, address);
    assert_eq!(window.bar, 0);
}

#[test]
fn bar32_address_is_aligned_down_to_the_size() {
    let mut bridge = bridge();
    let address = PciAddress::bus0(2, 0).unwrap();
    let mut function = generic_function(2, 0);
    function
        .add_memory_bar(0, 0x1000, BarKind::Memory32, false)
        .unwrap();
    bridge.add_function(function).unwrap();
    assert!(bridge.config_write(address, cfg::BAR0, 4, 0x0000_2345));
    assert_eq!(bridge.config_read(address, cfg::BAR0, 4), Some(0x0000_2000));
}

#[test]
fn bar64_probe_reads_low_and_high_masks() {
    let (mut bridge, address) = virtio_bridge(virtio_device_type::CONSOLE);
    assert!(bridge.config_write(address, cfg::BAR0, 4, 0xFFFF_FFFF));
    assert_eq!(bridge.config_read(address, cfg::BAR0, 4), Some(0xFFFF_8004));
    assert!(bridge.config_write(address, cfg::BAR1, 4, 0xFFFF_FFFF));
    assert_eq!(bridge.config_read(address, cfg::BAR1, 4), Some(0xFFFF_FFFF));
}

#[test]
fn bar64_remap_above_four_gib() {
    let (mut bridge, address) = virtio_bridge(virtio_device_type::CONSOLE);
    program_bar(&mut bridge, address, 0x1_0000_0000);
    assert_eq!(bridge.config_read(address, cfg::BAR0, 4), Some(0x0000_0004));
    assert_eq!(bridge.config_read(address, cfg::BAR1, 4), Some(0x0000_0001));
    let window = bridge
        .memory_map()
        .find(0x1_0000_0000)
        .expect("64-bit BAR window");
    assert_eq!(window.base, 0x1_0000_0000);
    assert_eq!(window.size, VIRTIO_BAR_SIZE);
}

#[test]
fn bar_type_and_prefetchable_bits_are_reported() {
    let bar = Bar::new(0, BarKind::Memory32, 0x1000, true).unwrap();
    assert_eq!(bar.kind(), BarKind::Memory32);
    assert!(bar.prefetchable());
    assert_eq!(bar.low_dword() & 0x8, 0x8);
    let mut bar = bar;
    bar.write_low(0xFFFF_FFFF);
    assert_eq!(bar.low_dword() & 0x8, 0x8);
    assert_eq!(bar.low_dword() & 0x1, 0);
}

#[test]
fn io_bar_probe_program_and_no_memory_window() {
    let mut bridge = bridge();
    let address = PciAddress::bus0(4, 0).unwrap();
    let mut function = generic_function(4, 0);
    function.add_io_bar(0, 16).unwrap();
    bridge.add_function(function).unwrap();
    assert!(bridge.config_write(address, cfg::BAR0, 4, 0xFFFF_FFFF));
    assert_eq!(bridge.config_read(address, cfg::BAR0, 4), Some(0xFFFF_FFF1));
    assert!(bridge.config_write(address, cfg::BAR0, 4, 0x0000_03F8));
    assert_eq!(bridge.config_read(address, cfg::BAR0, 4), Some(0x0000_03F1));
    assert!(bridge.memory_map().find(0x3F0).is_none());
}

#[test]
fn multifunction_header_bit_is_set_for_shared_slots() {
    let mut bridge = bridge();
    bridge
        .add_function(generic_function(5, 0))
        .expect("first function");
    bridge
        .add_function(generic_function(5, 1))
        .expect("second function");
    let first = bridge
        .config_read(PciAddress::bus0(5, 0).unwrap(), cfg::HEADER_TYPE, 1)
        .unwrap();
    let second = bridge
        .config_read(PciAddress::bus0(5, 1).unwrap(), cfg::HEADER_TYPE, 1)
        .unwrap();
    assert_ne!(first & 0x80, 0);
    assert_ne!(second & 0x80, 0);
}

#[test]
fn capability_chain_is_linked_and_bounded() {
    let (bridge, address) = virtio_bridge(virtio_device_type::CONSOLE);
    let function = bridge.function(address).expect("virtio function");
    let headers = function.capability_headers();
    assert_eq!(headers.len(), 7);
    assert_eq!(headers[0].offset, 0x40);
    assert_eq!(headers[0].id, pci::capability_id::VENDOR);
    assert_eq!(headers[5].id, pci::capability_id::MSI);
    assert_eq!(headers[6].id, pci::capability_id::MSIX);
    assert_eq!(headers[6].next, 0);
}

#[test]
fn virtio_capability_windows_are_consistent() {
    let (bridge, address) = virtio_bridge(virtio_device_type::CONSOLE);
    let function = bridge.function(address).unwrap();
    let capabilities = function.capabilities();
    assert_eq!(capabilities.len(), 7);
    let mut types = Vec::new();
    for capability in &capabilities {
        if let Capability::Virtio(virtio) = capability {
            types.push(virtio.cfg_type);
            assert_eq!(virtio.bar, 0);
        }
    }
    assert_eq!(
        types,
        alloc::vec![
            virtio_cfg_type::COMMON,
            virtio_cfg_type::NOTIFY,
            virtio_cfg_type::ISR,
            virtio_cfg_type::DEVICE,
            virtio_cfg_type::PCI
        ]
    );
    assert_eq!(
        function
            .virtio_capability(virtio_cfg_type::COMMON)
            .unwrap()
            .mmio_offset,
        pci::virtio_window::COMMON
    );
    assert_eq!(
        function
            .virtio_capability(virtio_cfg_type::NOTIFY)
            .unwrap()
            .length,
        pci::VIRTIO_NOTIFY_SIZE
    );
}

#[test]
fn msi_and_msix_are_discovered_without_enabling() {
    let (bridge, address) = virtio_bridge(virtio_device_type::CONSOLE);
    let function = bridge.function(address).unwrap();
    let msi = function.msi_capability().expect("MSI advertised");
    let msix = function.msix_capability().expect("MSI-X advertised");
    assert_eq!(msi.vectors, 2);
    assert_eq!(msix.table_size, 3);
    assert_eq!(msix.table_bar, 0);
    assert_eq!(msix.table_offset, pci::MSIX_TABLE_OFFSET);
    assert_eq!(msix.pba_bar, 0);
    assert_eq!(msix.pba_offset, pci::MSIX_PBA_OFFSET);
}

#[test]
fn msix_table_enable_masking_and_pending_delivery() {
    let (mut bridge, address) = virtio_bridge(virtio_device_type::CONSOLE);
    program_bar(&mut bridge, address, 0x2_0000);
    let base = 0x2_0000u64;
    let cap = bridge
        .function(address)
        .unwrap()
        .msix_capability()
        .expect("MSI-X capability")
        .config_offset as u16;
    let table_base = base + u64::from(pci::virtio_window::MSIX_TABLE);
    let pba_base = base + u64::from(pci::virtio_window::MSIX_PBA);
    // Vector 1: masked at first, address/data directed at one APIC.
    assert!(bridge.mmio_write(table_base + 16, 4, 0xFEE0_1000));
    assert!(bridge.mmio_write(table_base + 20, 4, 0));
    assert!(bridge.mmio_write(table_base + 24, 4, 0x25));
    assert!(bridge.mmio_write(table_base + 28, 4, 1));
    assert_eq!(bridge.mmio_read(table_base + 24, 4), Some(0x25));
    assert_eq!(bridge.mmio_read(table_base + 28, 4), Some(1));
    // Table/PBA offset registers are read-only.
    assert!(!bridge.config_write(address, cap + 4, 4, 0x1000));
    // Enable MSI-X: bit 15, table size bits (2) preserved.
    assert!(bridge.config_write(address, cap + 2, 2, u32::from(pci::msix_control::ENABLE)));
    assert_eq!(
        bridge.config_read(address, cap + 2, 2),
        Some(0x8002),
        "the enable bit is writable, table size bits stay read-only"
    );
    // Program queue 0 with MSI-X vector 1 and notify.
    assert!(bridge.mmio_write(base + 0x18, 2, 8));
    assert!(bridge.mmio_write(base + 0x1A, 2, 1));
    assert!(bridge.mmio_write(base + 0x20, 4, 0x2000));
    assert!(bridge.mmio_write(base + 0x28, 4, 0x3000));
    assert!(bridge.mmio_write(base + 0x30, 4, 0x4000));
    assert!(bridge.mmio_write(base + 0x1C, 2, 1));
    let off = bridge.mmio_read(base + 0x1E, 2).unwrap();
    let notify = base + u64::from(pci::virtio_window::NOTIFY) + u64::from(off) * 2;
    assert!(bridge.mmio_write(notify, 2, 0));
    // Vector 1 is masked: the interrupt is pending, no message yet.
    assert!(bridge.take_pending_msi().is_empty());
    assert_eq!(bridge.mmio_read(pba_base, 4), Some(0x2));
    // Unmasking the vector flushes the pending bit into a message.
    assert!(bridge.mmio_write(table_base + 28, 4, 0));
    assert_eq!(bridge.take_pending_msi(), alloc::vec![(0xFEE0_1000, 0x25)]);
    assert_eq!(bridge.mmio_read(pba_base, 4), Some(0));
    // Unmasked and enabled: the next notify raises the message immediately.
    assert!(bridge.mmio_write(notify, 2, 0));
    assert_eq!(bridge.take_pending_msi(), alloc::vec![(0xFEE0_1000, 0x25)]);
    // Function mask suppresses delivery and sets the pending bit again.
    assert!(bridge.config_write(
        address,
        cap + 2,
        2,
        u32::from(pci::msix_control::ENABLE | pci::msix_control::FUNCTION_MASK)
    ));
    assert!(bridge.mmio_write(notify, 2, 0));
    assert!(bridge.take_pending_msi().is_empty());
    assert_eq!(bridge.mmio_read(pba_base, 4), Some(0x2));
    // Clearing the function mask releases the pending message.
    assert!(bridge.config_write(address, cap + 2, 2, u32::from(pci::msix_control::ENABLE)));
    assert_eq!(bridge.take_pending_msi(), alloc::vec![(0xFEE0_1000, 0x25)]);
    assert_eq!(bridge.mmio_read(pba_base, 4), Some(0));
}

#[test]
fn queue_completion_and_config_change_route_msix_vectors() {
    let (mut bridge, address) = virtio_bridge(virtio_device_type::CONSOLE);
    program_bar(&mut bridge, address, 0x3_0000);
    let base = 0x3_0000u64;
    let cap = bridge
        .function(address)
        .unwrap()
        .msix_capability()
        .expect("MSI-X capability")
        .config_offset as u16;
    let table_base = base + u64::from(pci::virtio_window::MSIX_TABLE);
    // Vector 0: config changes; vector 1: queue 0 completions.
    assert!(bridge.mmio_write(table_base, 4, 0xFEE0_0000));
    assert!(bridge.mmio_write(table_base + 8, 4, 0x31));
    assert!(bridge.mmio_write(table_base + 16, 4, 0xFEE0_0000));
    assert!(bridge.mmio_write(table_base + 20, 4, 0));
    assert!(bridge.mmio_write(table_base + 24, 4, 0x30));
    assert!(bridge.mmio_write(table_base + 28, 4, 0));
    assert!(bridge.config_write(
        address,
        cap + 2,
        2,
        u32::from(pci::msix_control::ENABLE)
    ));
    // Program queue 0 with MSI-X vector 1 and enable it.
    assert!(bridge.mmio_write(base + 0x18, 2, 8));
    assert!(bridge.mmio_write(base + 0x1A, 2, 1));
    assert!(bridge.mmio_write(base + 0x20, 4, 0x2000));
    assert!(bridge.mmio_write(base + 0x28, 4, 0x3000));
    assert!(bridge.mmio_write(base + 0x30, 4, 0x4000));
    assert!(bridge.mmio_write(base + 0x1C, 2, 1));
    // Queue completion (used-ring) raises vector 1.
    assert!(bridge.complete_virtio_queue(address, 0));
    assert_eq!(bridge.take_pending_msi(), alloc::vec![(0xFEE0_0000, 0x30)]);
    let off = bridge.mmio_read(base + 0x1E, 2).unwrap();
    let notify = base + u64::from(pci::virtio_window::NOTIFY) + u64::from(off) * 2;
    // A driver notify records the queue and raises the same vector.
    assert!(bridge.mmio_write(notify, 2, 0));
    assert_eq!(bridge.take_pending_msi(), alloc::vec![(0xFEE0_0000, 0x30)]);
    // Configuration changes raise the config vector (0) and bump generation.
    assert!(bridge.mmio_write(base + 0x10, 2, 0));
    bridge.virtio_mut(address).unwrap().notify_config_change();
    assert_eq!(bridge.take_pending_msi(), alloc::vec![(0xFEE0_0000, 0x31)]);
    assert_eq!(bridge.mmio_read(base + 0x15, 1), Some(1));
    // Disabling MSI-X falls back to the legacy ISR bits, no MSI messages.
    assert!(bridge.config_write(address, cap + 2, 2, 0));
    assert!(bridge.complete_virtio_queue(address, 0));
    bridge.virtio_mut(address).unwrap().notify_config_change();
    assert!(bridge.take_pending_msi().is_empty());
    assert_eq!(bridge.mmio_read(base + u64::from(pci::virtio_window::ISR), 1), Some(0x03));
    // No completion for a disabled or unknown queue.
    assert!(!bridge.complete_virtio_queue(address, 7));
}

#[test]
fn virtio_device_features_are_advertised() {
    let (bridge, address) = virtio_bridge(virtio_device_type::CONSOLE);
    let device = bridge.virtio(address).unwrap();
    assert_ne!(
        device.common.device_features() & virtio_features::VERSION_1,
        0
    );
    assert_ne!(
        device.common.device_features() & virtio_features::CONSOLE_SIZE,
        0
    );
    assert_eq!(device.common.num_queues(), 2);
    assert_eq!(device.common.device_status(), 0);
}

#[test]
fn driver_feature_writes_are_validated() {
    let (mut bridge, address) = virtio_bridge(virtio_device_type::CONSOLE);
    program_bar(&mut bridge, address, 0x1_0000);
    let base = 0x1_0000;
    assert!(bridge.mmio_write(base + u64::from(common_reg::DRIVER_FEATURE), 4, 1));
    assert_eq!(
        bridge.mmio_read(base + u64::from(common_reg::DRIVER_FEATURE), 4),
        Some(1)
    );
    // The console does not offer bit 2.
    assert!(!bridge.mmio_write(base + u64::from(common_reg::DRIVER_FEATURE), 4, 1 << 2));
    assert_eq!(
        bridge.mmio_read(base + u64::from(common_reg::DRIVER_FEATURE), 4),
        Some(1)
    );
}

#[test]
fn queue_programming_enables_the_queue() {
    let (mut bridge, address) = virtio_bridge(virtio_device_type::CONSOLE);
    program_bar(&mut bridge, address, 0x1_0000);
    let base = 0x1_0000;
    assert!(bridge.mmio_write(base + 0x16, 2, 0));
    assert!(bridge.mmio_write(base + 0x18, 2, 8));
    assert!(bridge.mmio_write(base + 0x20, 4, 0x2000));
    assert!(bridge.mmio_write(base + 0x28, 4, 0x3000));
    assert!(bridge.mmio_write(base + 0x30, 4, 0x4000));
    assert!(bridge.mmio_write(base + 0x1C, 2, 1));
    assert_eq!(bridge.mmio_read(base + 0x1C, 2), Some(1));
    assert_eq!(bridge.mmio_read(base + 0x18, 2), Some(8));
    assert_eq!(bridge.mmio_read(base + 0x1E, 2), Some(0));
}

#[test]
fn queue_enable_requires_sizes_and_addresses() {
    let (mut bridge, address) = virtio_bridge(virtio_device_type::CONSOLE);
    program_bar(&mut bridge, address, 0x1_0000);
    let base = 0x1_0000;
    assert!(bridge.mmio_write(base + 0x16, 2, 1));
    assert!(bridge.mmio_write(base + 0x18, 2, 8));
    // No addresses programmed yet.
    assert!(!bridge.mmio_write(base + 0x1C, 2, 1));
    assert!(bridge.mmio_write(base + 0x20, 4, 0x5000));
    assert!(bridge.mmio_write(base + 0x28, 4, 0x6000));
    assert!(bridge.mmio_write(base + 0x30, 4, 0x7000));
    assert!(bridge.mmio_write(base + 0x1C, 2, 1));
    assert_eq!(bridge.mmio_read(base + 0x1C, 2), Some(1));
}

#[test]
fn queue_address_alignment_is_enforced() {
    let (mut bridge, address) = virtio_bridge(virtio_device_type::CONSOLE);
    program_bar(&mut bridge, address, 0x1_0000);
    let base = 0x1_0000;
    assert!(bridge.mmio_write(base + 0x16, 2, 0));
    assert!(bridge.mmio_write(base + 0x18, 2, 8));
    assert!(bridge.mmio_write(base + 0x20, 4, 0x2001));
    assert!(bridge.mmio_write(base + 0x28, 4, 0x3000));
    assert!(bridge.mmio_write(base + 0x30, 4, 0x4000));
    assert!(!bridge.mmio_write(base + 0x1C, 2, 1));
}

#[test]
fn queue_size_must_be_a_power_of_two() {
    let (mut bridge, address) = virtio_bridge(virtio_device_type::CONSOLE);
    program_bar(&mut bridge, address, 0x1_0000);
    let base = 0x1_0000;
    assert!(bridge.mmio_write(base + 0x16, 2, 0));
    assert!(!bridge.mmio_write(base + 0x18, 2, 3));
    assert!(!bridge.mmio_write(base + 0x18, 2, 1024));
    assert!(bridge.mmio_write(base + 0x18, 2, 16));
    assert_eq!(bridge.mmio_read(base + 0x18, 2), Some(16));
}

#[test]
fn queue_selection_out_of_range_is_rejected() {
    let (mut bridge, address) = virtio_bridge(virtio_device_type::CONSOLE);
    program_bar(&mut bridge, address, 0x1_0000);
    let base = 0x1_0000;
    assert!(bridge.mmio_write(base + 0x16, 2, 5));
    assert_eq!(bridge.mmio_read(base + 0x18, 2), None);
    assert!(!bridge.mmio_write(base + 0x18, 2, 8));
    // Selecting a valid queue again is always allowed.
    assert!(bridge.mmio_write(base + 0x16, 2, 0));
}

#[test]
fn notify_offsets_and_queue_notifications_are_recorded() {
    let (mut bridge, address) = virtio_bridge(virtio_device_type::CONSOLE);
    program_bar(&mut bridge, address, 0x1_0000);
    let base = 0x1_0000;
    for (queue, desc) in [(0u16, 0x2000u32), (1, 0x4000)] {
        assert!(bridge.mmio_write(base + 0x16, 2, u32::from(queue)));
        assert!(bridge.mmio_write(base + 0x18, 2, 8));
        assert!(bridge.mmio_write(base + 0x20, 4, desc));
        assert!(bridge.mmio_write(base + 0x28, 4, desc + 0x1000));
        assert!(bridge.mmio_write(base + 0x30, 4, desc + 0x2000));
        assert!(bridge.mmio_write(base + 0x1C, 2, 1));
    }
    let notify_base = base + u64::from(pci::virtio_window::NOTIFY);
    let off0 = bridge.mmio_read(base + 0x1E, 2).unwrap();
    assert_eq!(off0, 1);
    assert!(bridge.mmio_write(notify_base + u64::from(off0) * 2, 2, 1));
    assert!(bridge.mmio_write(notify_base, 2, 0));
    let device = bridge.virtio_mut(address).unwrap();
    let notifications = device.take_notifications();
    assert_eq!(notifications, alloc::vec![1, 0]);
    assert!(!bridge.mmio_write(notify_base + 0x20, 2, 0));
}

#[test]
fn isr_is_read_to_clear() {
    let (mut bridge, address) = virtio_bridge(virtio_device_type::CONSOLE);
    program_bar(&mut bridge, address, 0x1_0000);
    let base = 0x1_0000;
    bridge.virtio_mut(address).unwrap().raise_isr(0x01);
    let isr = base + u64::from(pci::virtio_window::ISR);
    assert_eq!(bridge.mmio_read(isr, 1), Some(1));
    assert_eq!(bridge.mmio_read(isr, 1), Some(0));
    assert!(!bridge.mmio_write(isr, 1, 0x01));
}

#[test]
fn device_specific_config_is_read_only() {
    let (mut bridge, address) = virtio_bridge(virtio_device_type::CONSOLE);
    program_bar(&mut bridge, address, 0x1_0000);
    let device_cfg = 0x1_0000 + u64::from(pci::virtio_window::DEVICE_CFG);
    assert_eq!(
        bridge.mmio_read(device_cfg, 4),
        Some(u32::from(pci::CONSOLE_COLUMNS) | (u32::from(pci::CONSOLE_ROWS) << 16))
    );
    assert!(!bridge.mmio_write(device_cfg, 4, 0));
}

#[test]
fn block_device_reports_capacity() {
    let (mut bridge, address) = virtio_bridge(virtio_device_type::BLOCK);
    program_bar(&mut bridge, address, 0x1_0000);
    let device_cfg = 0x1_0000 + u64::from(pci::virtio_window::DEVICE_CFG);
    assert_eq!(
        bridge.mmio_read(device_cfg, 4),
        Some(pci::BLOCK_CAPACITY_SECTORS as u32)
    );
}

#[test]
fn pci_configuration_window_exposes_config_space() {
    let (mut bridge, address) = virtio_bridge(virtio_device_type::CONSOLE);
    program_bar(&mut bridge, address, 0x1_0000);
    let window = 0x1_0000 + u64::from(pci::virtio_window::PCI_CFG);
    assert_eq!(
        bridge.mmio_read(window, 4),
        Some(u32::from(VIRTIO_VENDOR_ID) | (u32::from(VIRTIO_MODERN_DEVICE_ID_BASE + 3) << 16))
    );
    assert!(!bridge.mmio_write(window, 4, 0));
}

#[test]
fn mmio_out_of_bounds_and_absent_devices_are_rejected() {
    let (mut bridge, address) = virtio_bridge(virtio_device_type::CONSOLE);
    program_bar(&mut bridge, address, 0x1_0000);
    assert_eq!(bridge.mmio_read(0x1_0000 + VIRTIO_BAR_SIZE, 4), None);
    assert_eq!(bridge.mmio_read(0x1_7FFE, 4), None);
    assert!(!bridge.mmio_write(0x1_0000 + VIRTIO_BAR_SIZE, 4, 0));
    assert_eq!(bridge.mmio_read(0xDEAD_0000, 4), None);
    assert!(!bridge.mmio_write(0xDEAD_0000, 4, 0));
}

#[test]
fn memory_map_boundaries_are_exclusive() {
    let (mut bridge, address) = virtio_bridge(virtio_device_type::CONSOLE);
    program_bar(&mut bridge, address, 0x1_0000);
    assert!(bridge.memory_map().contains(0x1_0000));
    assert!(bridge.memory_map().contains(0x1_0000 + VIRTIO_BAR_SIZE - 1));
    assert!(!bridge.memory_map().contains(0x1_0000 + VIRTIO_BAR_SIZE));
}

#[test]
fn legacy_pirq_rotation_is_programmed() {
    let bridge = bridge();
    let routing = bridge.routing();
    assert_eq!(routing.gsi(0, 1), Some(16));
    assert_eq!(routing.gsi(0, 2), Some(17));
    assert_eq!(routing.gsi(1, 1), Some(17));
    assert_eq!(routing.gsi(1, 4), Some(16));
    assert_eq!(routing.gsi(3, 1), Some(19));
    assert_eq!(routing.gsi(0, 0), None);
}

#[test]
fn interrupt_line_and_pin_are_exposed() {
    let (mut bridge, address) = virtio_bridge(virtio_device_type::CONSOLE);
    // Slot 3 INTA rotates to GSI 19 in the default table.
    assert_eq!(bridge.function(address).unwrap().interrupt_pin(), 1);
    assert_eq!(bridge.function(address).unwrap().interrupt_line(), 19);
    bridge.routing_mut().set(3, 1, 42).unwrap();
    assert_eq!(bridge.routing().gsi(3, 1), Some(42));
    // Firmware writes the line into the configuration space.
    assert!(bridge.config_write(address, cfg::INTERRUPT_LINE, 1, 42));
    assert_eq!(bridge.function(address).unwrap().interrupt_line(), 42);
    assert!(!bridge.config_write(address, cfg::INTERRUPT_PIN, 1, 2));
}

#[test]
fn device_status_reset_clears_driver_state() {
    let (mut bridge, address) = virtio_bridge(virtio_device_type::CONSOLE);
    program_bar(&mut bridge, address, 0x1_0000);
    let base = 0x1_0000;
    assert!(bridge.mmio_write(base + 0x08, 4, 1));
    assert!(bridge.mmio_write(base + 0x16, 2, 0));
    assert!(bridge.mmio_write(base + 0x18, 2, 8));
    assert!(bridge.mmio_write(base + 0x20, 4, 0x2000));
    assert!(bridge.mmio_write(base + 0x28, 4, 0x3000));
    assert!(bridge.mmio_write(base + 0x30, 4, 0x4000));
    assert!(bridge.mmio_write(base + 0x1C, 2, 1));
    assert!(bridge.mmio_write(base + 0x14, 1, 0));
    assert_eq!(
        bridge
            .function(address)
            .unwrap()
            .virtio()
            .unwrap()
            .common
            .driver_features(),
        0
    );
    assert_eq!(bridge.mmio_read(base + 0x1C, 2), Some(0));
}

#[test]
fn device_status_applies_feature_and_status_validation() {
    let (mut bridge, address) = virtio_bridge(virtio_device_type::CONSOLE);
    program_bar(&mut bridge, address, 0x1_0000);
    let base = 0x1_0000;
    let status_offset = base + u64::from(common_reg::DEVICE_STATUS);
    // Requesting a feature without VIRTIO_F_VERSION_1 must fail FEATURES_OK.
    assert!(bridge.mmio_write(base + u64::from(common_reg::DRIVER_FEATURE), 4, 1));
    assert!(bridge.mmio_write(
        status_offset,
        1,
        u32::from(virtio_status::FEATURES_OK | virtio_status::DRIVER_OK)
    ));
    assert_eq!(
        bridge.mmio_read(status_offset, 1),
        Some(u32::from(virtio_status::FAILED | virtio_status::DRIVER_OK))
    );
    // Reset, request the console feature together with VERSION_1, and finish.
    assert!(bridge.mmio_write(status_offset, 1, 0));
    assert!(bridge.mmio_write(base + u64::from(common_reg::DRIVER_FEATURE), 4, 1));
    assert!(bridge.mmio_write(base + 0x0C, 4, 1));
    assert!(bridge.mmio_write(
        status_offset,
        1,
        u32::from(virtio_status::ACKNOWLEDGE | virtio_status::DRIVER | virtio_status::FEATURES_OK)
    ));
    assert_eq!(
        bridge.mmio_read(status_offset, 1),
        Some(u32::from(
            virtio_status::ACKNOWLEDGE | virtio_status::DRIVER | virtio_status::FEATURES_OK
        ))
    );
    assert!(bridge.mmio_write(
        status_offset,
        1,
        u32::from(
            virtio_status::ACKNOWLEDGE
                | virtio_status::DRIVER
                | virtio_status::FEATURES_OK
                | virtio_status::DRIVER_OK
        )
    ));
    // Unknown status bits fail the device and clear FEATURES_OK.
    assert!(bridge.mmio_write(status_offset, 1, 0x2F));
    assert_eq!(
        bridge.mmio_read(status_offset, 1),
        Some(u32::from(
            virtio_status::FAILED
                | virtio_status::ACKNOWLEDGE
                | virtio_status::DRIVER
                | virtio_status::DRIVER_OK
        ))
    );
}

#[test]
fn devices_are_enumerated_in_address_order() {
    let mut bridge = bridge();
    let console = bridge.add_virtio(2, virtio_device_type::CONSOLE).unwrap();
    let net = bridge.add_virtio(1, virtio_device_type::NET).unwrap();
    let devices = bridge.enumerate();
    let addresses: Vec<PciAddress> = devices.iter().map(|device| device.address).collect();
    assert_eq!(
        addresses,
        alloc::vec![PciAddress::bus0(0, 0).unwrap(), net, console]
    );
    let net_info = devices[1];
    assert_eq!(net_info.class_code, class_code::VIRTIO);
    assert_eq!(net_info.device_id, VIRTIO_MODERN_DEVICE_ID_BASE + 1);
}

#[test]
fn duplicate_function_is_rejected() {
    let mut bridge = bridge();
    bridge.add_function(generic_function(6, 0)).unwrap();
    let result = bridge.add_function(generic_function(6, 0));
    assert_eq!(result, Err(PciError::DuplicateFunction));
}

#[test]
fn mmio_lanes_cannot_cross_a_register_dword() {
    let (mut bridge, address) = virtio_bridge(virtio_device_type::CONSOLE);
    program_bar(&mut bridge, address, 0x1_0000);
    assert_eq!(bridge.mmio_read(0x1_0017, 2), None);
    assert!(!bridge.mmio_write(0x1_0017, 2, 0));
    assert_eq!(bridge.mmio_read(0x1_0014, 1), Some(0));
}

#[test]
fn block_read_only_feature_matches_the_selected_mode() {
    let (mut bridge, address) = virtio_bridge(virtio_device_type::BLOCK);
    assert_ne!(
        bridge.virtio(address).unwrap().common.device_features() & virtio_features::BLOCK_RO,
        0
    );
    assert!(bridge
        .virtio_mut(address)
        .unwrap()
        .set_block_read_only(false));
    assert_eq!(
        bridge.virtio(address).unwrap().common.device_features() & virtio_features::BLOCK_RO,
        0
    );
    assert!(bridge
        .virtio_mut(address)
        .unwrap()
        .set_block_read_only(true));
    assert_ne!(
        bridge.virtio(address).unwrap().common.device_features() & virtio_features::BLOCK_RO,
        0
    );
}

#[test]
fn pci_state_round_trips_and_rejects_forged_msix_lengths() {
    let (bridge, _) = virtio_bridge(virtio_device_type::BLOCK);
    let bytes = bridge.snapshot_state();
    let mut restored = PciHostBridge::new();
    assert!(restored.restore_state(&bytes));
    assert_eq!(restored.snapshot_state(), bytes);

    // Block device: 2 MSI-X vectors (queues + 1), empty message queue.
    let len = bytes.len();
    let pending_count_at = len - 4 - 2 - 4;
    let entries_count_at = pending_count_at - 2 * 13 - 4;
    let read_u32 = |bytes: &[u8], at: usize| {
        u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
    };
    assert_eq!(read_u32(&bytes, pending_count_at), 2);
    assert_eq!(read_u32(&bytes, entries_count_at), 2);

    for (at, count) in [
        (pending_count_at, 1u32),
        (pending_count_at, 256),
        (entries_count_at, 1),
        (entries_count_at, 256),
    ] {
        let mut forged = bytes.clone();
        forged[at..at + 4].copy_from_slice(&count.to_le_bytes());
        let mut target = PciHostBridge::new();
        assert!(!target.restore_state(&forged), "forged count {count} at {at}");
    }

    for cut in 0..bytes.len() {
        let mut target = PciHostBridge::new();
        assert!(!target.restore_state(&bytes[..cut]), "truncated at {cut}");
    }
    let mut trailing = bytes.clone();
    trailing.push(0);
    let mut target = PciHostBridge::new();
    assert!(!target.restore_state(&trailing));
}

#[test]
fn pci_restore_forged_or_truncated_state_never_panics() {
    let (bridge, _) = virtio_bridge(virtio_device_type::BLOCK);
    let bytes = bridge.snapshot_state();
    let address = PciAddress::bus0(3, 0).unwrap();
    for index in 0..bytes.len() {
        for value in [0x00u8, 0x01, 0x80, 0xFF] {
            let mut mutated = bytes.clone();
            mutated[index] = value;
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(
                || {
                    let mut target = PciHostBridge::new();
                    if !target.restore_state(&mutated) {
                        return;
                    }
                    if let Some(device) = target.function_mut(address).and_then(|f| f.virtio_mut())
                    {
                        device.raise_msix(0);
                        device.raise_msix(1);
                        device.raise_msix(2);
                        device.msix_table_write(pci::MSIX_TABLE_OFFSET, 4, 0xFFFF_FFFF);
                        device.notify_config_change();
                        let _ = device.take_msi_messages();
                    }
                },
            ));
            assert!(outcome.is_ok(), "panic at byte {index} value {value:#x}");
        }
    }
}

fn snapshot_virtio_offsets(bytes: &[u8]) -> (usize, usize) {
    let read_u32 = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
    let mut pos = 4usize;
    let routes = read_u32(pos);
    pos += 4 + routes * 3;
    let functions = read_u32(pos);
    pos += 4;
    for _ in 0..functions {
        pos += 3 + pci::CONFIG_SPACE_SIZE;
        for _ in 0..6 {
            let present = bytes[pos];
            pos += 1;
            if present != 0 {
                pos += 21;
            }
        }
        let kind = bytes[pos];
        pos += 1;
        if kind == 1 {
            // device_type, features, driver features, msix_config, num_queues,
            // device_status, config_generation, then queue_select.
            let queue_select = pos + 1 + 8 + 8 + 2 + 2 + 1 + 1;
            let queue0 = queue_select + 2 + 4;
            return (queue_select, queue0);
        }
    }
    panic!("virtio function present in snapshot");
}

#[test]
fn forged_pci_queue_and_device_fields_are_validated() {
    let (bridge, _) = virtio_bridge(virtio_device_type::CONSOLE);
    let bytes = bridge.snapshot_state();
    let (queue_select_at, queue0) = snapshot_virtio_offsets(&bytes);
    let mut target = PciHostBridge::new();

    // queue_select must be below num_queues (2 for the console).
    let mut forged = bytes.clone();
    forged[queue_select_at..queue_select_at + 2].copy_from_slice(&2u16.to_le_bytes());
    assert!(!target.restore_state(&forged));
    forged[queue_select_at..queue_select_at + 2].copy_from_slice(&1u16.to_le_bytes());
    assert!(target.restore_state(&forged));

    // queue size must be zero or a power of two <= QUEUE_MAX_SIZE.
    for bad_size in [3u16, 512] {
        let mut forged = bytes.clone();
        forged[queue0..queue0 + 2].copy_from_slice(&bad_size.to_le_bytes());
        assert!(!target.restore_state(&forged), "size {bad_size}");
    }

    // An enabled queue needs a non-zero size and aligned non-zero addresses.
    let mut forged = bytes.clone();
    forged[queue0 + 4] = 1;
    assert!(!target.restore_state(&forged));
    let mut forged = bytes.clone();
    forged[queue0..queue0 + 2].copy_from_slice(&8u16.to_le_bytes());
    forged[queue0 + 4] = 1;
    assert!(!target.restore_state(&forged));
    let mut forged = bytes.clone();
    forged[queue0..queue0 + 2].copy_from_slice(&8u16.to_le_bytes());
    forged[queue0 + 5..queue0 + 13].copy_from_slice(&0x2000u64.to_le_bytes());
    forged[queue0 + 13..queue0 + 21].copy_from_slice(&0x3000u64.to_le_bytes());
    forged[queue0 + 21..queue0 + 29].copy_from_slice(&0x4000u64.to_le_bytes());
    forged[queue0 + 4] = 1;
    assert!(target.restore_state(&forged));
    let mut forged = bytes.clone();
    forged[queue0..queue0 + 2].copy_from_slice(&8u16.to_le_bytes());
    forged[queue0 + 5..queue0 + 13].copy_from_slice(&0x2001u64.to_le_bytes());
    forged[queue0 + 13..queue0 + 21].copy_from_slice(&0x3000u64.to_le_bytes());
    forged[queue0 + 21..queue0 + 29].copy_from_slice(&0x4000u64.to_le_bytes());
    forged[queue0 + 4] = 1;
    assert!(!target.restore_state(&forged));

    // Queue MSI-X vector must be NONE or below the model vector count (3).
    let mut forged = bytes.clone();
    forged[queue0 + 2..queue0 + 4].copy_from_slice(&3u16.to_le_bytes());
    assert!(!target.restore_state(&forged));
    let mut forged = bytes.clone();
    forged[queue0 + 2..queue0 + 4].copy_from_slice(&pci::MSIX_VECTOR_NONE.to_le_bytes());
    assert!(target.restore_state(&forged));
}

#[test]
fn forged_restore_then_every_common_register_write_is_error_free() {
    let address = PciAddress::bus0(3, 0).unwrap();
    let writes: &[(u16, u8, u32)] = &[
        (common_reg::QUEUE_SELECT, 2, 0),
        (common_reg::QUEUE_SIZE, 2, 8),
        (common_reg::QUEUE_MSIX_VECTOR, 2, 0),
        (common_reg::QUEUE_DESC, 4, 0x1000),
        (common_reg::QUEUE_AVAIL, 4, 0x2000),
        (common_reg::QUEUE_USED, 4, 0x3000),
        (common_reg::QUEUE_ENABLE, 2, 1),
    ];
    for device_type in [
        virtio_device_type::NET,
        virtio_device_type::BLOCK,
        virtio_device_type::CONSOLE,
        virtio_device_type::RNG,
        virtio_device_type::BALLOON,
        virtio_device_type::VSOCK,
    ] {
        let (bridge, _) = virtio_bridge(device_type);
        let bytes = bridge.snapshot_state();
        for index in 0..bytes.len() {
            for value in [0x00u8, 0x01, 0x80, 0xFF] {
                let mut mutated = bytes.clone();
                mutated[index] = value;
                let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(
                    || -> Result<(), (u16, pci::PciError)> {
                        let mut target = PciHostBridge::new();
                        if !target.restore_state(&mutated) {
                            return Ok(());
                        }
                        let restored_address = target
                            .enumerate()
                            .into_iter()
                            .map(|info| info.address)
                            .find(|&candidate| target.virtio(candidate).is_some())
                            .expect("restored virtio function");
                        let device = target
                            .function_mut(restored_address)
                            .and_then(|function| function.virtio_mut())
                            .expect("restored virtio function");
                        for &(offset, size, write_value) in writes {
                            if let Err(error) = device.common.write(offset, size, write_value) {
                                return Err((offset, error));
                            }
                        }
                        Ok(())
                    },
                ));
                match outcome {
                    Ok(Ok(())) => {}
                    Ok(Err((offset, error))) => panic!(
                        "type {device_type} byte {index} value {value:#x}: register {offset:#x} failed: {error:?}"
                    ),
                    Err(_) => panic!(
                        "type {device_type} byte {index} value {value:#x}: panic"
                    ),
                }
            }
        }
    }
}
