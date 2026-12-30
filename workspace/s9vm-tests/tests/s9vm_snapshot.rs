//! L2: pure s9vm world snapshot/migration codec.
//!
//! Exercises the kernel `snapshot` module verbatim: CPU registers and local
//! APIC state, guest memory regions, device state blobs, deterministic
//! encoding and corruption rejection.

extern crate alloc;

#[path = "../../kernel/src/s9vm/ap_sched.rs"]
mod ap_sched;
#[path = "../../kernel/src/s9vm/apic.rs"]
mod apic;
#[path = "../../kernel/src/s9vm/apicv.rs"]
mod apicv;
#[path = "../../kernel/src/s9vm/iommu.rs"]
mod iommu;
#[path = "../../kernel/src/s9vm/mmu.rs"]
mod mmu;
#[path = "../../kernel/src/s9vm/snapshot.rs"]
mod snapshot;

use ap_sched::{AutoApState, AutoSched};
use apic::{reg, LocalApic};
use apicv::{apic_reg, Apicv};
use iommu::{
    DeviceId, DomainId, IommuDomainSnapshot, IommuEntry, IommuSnapshot, IommuStats, LeafSize,
};
use mmu::Perms;
use snapshot::{
    fnv1a, DeviceState, MemoryRegion, SnapshotError, VcpuSnapshot, WorldSnapshot, MAGIC,
    MAX_NAME, MAX_VCPUS, VERSION,
};
use strat9_abi::vmm::VmmRegs;

fn sample_snapshot() -> WorldSnapshot {
    let mut apic0 = LocalApic::new(0);
    apic0.mmio_write(reg::TPR, 0x20);
    apic0.inject(0x40);
    let mut apic1 = LocalApic::new(1);
    apic1.mmio_write(reg::ICR_HIGH, 0);
    apic1.mmio_write(reg::ICR_LOW, 0x41);
    let mut auto1 = AutoSched::disabled();
    auto1.start();
    auto1.begin_run();
    assert!(auto1.on_halt());
    let mut apicv0 = Apicv::new(0);
    apicv0.set_eoi_exit(0x40, true);
    assert_eq!(
        apicv0.post_interrupt(0x41),
        apicv::PostOutcome::Posted
    );
    assert_eq!(apicv0.handle_notification(0xFE), 1);
    apicv0.virtual_apic.write(apic_reg::TPR, 4, 0x30);
    WorldSnapshot {
        name: b"snap-world".to_vec(),
        silo_id: 7,
        cmdline: b"root=/dev/vda quiet".to_vec(),
        vcpus: vec![
            VcpuSnapshot {
                id: 11,
                apic_id: 0,
                regs: VmmRegs {
                    abi_version: 7,
                    flags: 1,
                    rax: 0x1111,
                    rbx: 0x2222,
                    rip: 0x4000,
                    rsp: 0x8000,
                    rflags: 0x202,
                    cr0: 0x8000_0001,
                    cr3: 0x9000,
                    cr4: 0x20,
                    efer: 0xD01,
                    ..Default::default()
                },
                pending_nmi: true,
                smp_init_pending: false,
                smp_startup_pending: Some(0x08),
                apic: apic0.snapshot(),
                auto_sched: AutoSched::disabled().snapshot(),
                apicv: apicv0.snapshot(),
                apicv_hw: true,
                tsc_offset: 0x1000_0000_0000,
            },
            VcpuSnapshot {
                id: 12,
                apic_id: 1,
                regs: VmmRegs {
                    abi_version: 7,
                    rip: 0xFFFF0,
                    cr0: 0x20,
                    cr4: 0x2000,
                    rflags: 2,
                    ..Default::default()
                },
                pending_nmi: false,
                smp_init_pending: true,
                smp_startup_pending: None,
                apic: apic1.snapshot(),
                auto_sched: auto1.snapshot(),
                apicv: Apicv::new(1).snapshot(),
                apicv_hw: false,
                tsc_offset: (-4096i64) as u64,
            },
        ],
        memory: vec![
            MemoryRegion {
                gpa: 0x1000,
                data: (0..4096).map(|value| (value & 0xFF) as u8).collect(),
            },
            MemoryRegion {
                gpa: 0x20_0000,
                data: vec![0xAA; 8192],
            },
        ],
        devices: vec![
            DeviceState {
                id: 1,
                data: b"device-blob".to_vec(),
            },
            DeviceState {
                id: 2,
                data: vec![1, 2, 3, 4],
            },
        ],
        iommu: IommuSnapshot {
            domains: vec![IommuDomainSnapshot {
                id: DomainId(3),
                entries: vec![
                    IommuEntry {
                        gpa: 0x1000,
                        hpa: 0x20_0000,
                        size: LeafSize::Page4K,
                        perms: Perms::read_write(),
                    },
                    IommuEntry {
                        gpa: 0x20_0000,
                        hpa: 0x40_0000,
                        size: LeafSize::Page2M,
                        perms: Perms {
                            read: true,
                            write: false,
                            execute: true,
                        },
                    },
                ],
            }],
            devices: vec![(DeviceId(0x100), DomainId(3))],
            passthrough: vec![(DeviceId(0x200), Perms::read_write())],
            next_domain_id: 4,
            stats: IommuStats {
                mapped_pages: 513,
                unmapped_pages: 2,
                translations: 7,
                faults: 1,
            },
            interrupt_remapping: true,
            msi_routes: vec![(
                DeviceId(0x100),
                0x41,
                iommu::MsiRoute {
                    address: 0xFEE0_2000,
                    data: 0x55,
                },
            )],
            faults: vec![iommu::IommuFault {
                device: DeviceId(0x100),
                iova: 0x9000,
                access: Some(iommu::Access::Write),
                kind: iommu::FaultKind::Permission,
            }],
            faults_dropped: 2,
        },
    }
}

#[test]
fn empty_snapshot_roundtrips() {
    let empty = WorldSnapshot::new();
    let bytes = empty.encode().expect("encodes");
    assert_eq!(&bytes[..8], &MAGIC);
    let decoded = WorldSnapshot::decode(&bytes).expect("decodes");
    assert_eq!(decoded, empty);
}

#[test]
fn full_snapshot_roundtrips_all_state() {
    let snapshot = sample_snapshot();
    let bytes = snapshot.encode().expect("encodes");
    let decoded = WorldSnapshot::decode(&bytes).expect("decodes");
    assert_eq!(decoded, snapshot);
    assert_eq!(decoded.vcpus.len(), 2);
    assert_eq!(decoded.memory[0].data.len(), 4096);
    assert_eq!(decoded.memory[0].data[0x123], 0x23);
    assert_eq!(decoded.devices[0].data, b"device-blob");
    assert_eq!(decoded.iommu, snapshot.iommu);
    assert_eq!(decoded.iommu.domains[0].entries[1].size, LeafSize::Page2M);
    assert_eq!(decoded.iommu.passthrough, snapshot.iommu.passthrough);
    // The decoded IOMMU snapshot rebuilds a working model.
    let model = iommu::IommuModel::from_snapshot(&decoded.iommu).expect("valid iommu");
    assert_eq!(model.snapshot(), snapshot.iommu);
    // Local APIC state and pending IPI survive restoration.
    let apic0 = decoded.vcpus[0].restore_apic();
    assert_eq!(apic0.apic_id(), 0);
    assert_eq!(apic0.tpr(), 0x20);
    assert_eq!(apic0.pending_vector(), Some(0x40));
    let apic1 = decoded.vcpus[1].restore_apic();
    assert_eq!(apic1.apic_id(), 1);
    // The restored APIC carries the queued outbound ICR write.
    let mut restored = apic1;
    assert_eq!(restored.take_pending_ipi(), Some((0x41, 0)));
    // Autonomous AP scheduler and APICv state survive the round-trip.
    assert_eq!(decoded.vcpus[1].auto_sched.state, AutoApState::Halted);
    assert_eq!(decoded.vcpus[1].auto_sched.auto_runs, 1);
    assert_eq!(decoded.vcpus[1].auto_sched.suppressed_halts, 1);
    assert!(decoded.vcpus[0].apicv_hw);
    assert!(!decoded.vcpus[1].apicv_hw);
    assert_eq!(decoded.vcpus[0].apicv, snapshot.vcpus[0].apicv);
    assert_eq!(decoded.vcpus[0].apicv.virtual_apic.tpr(), 0x30);
    assert_ne!(
        decoded.vcpus[0].apicv.eoi_exit_bitmap[0x40 / 32] & (1 << (0x40 % 32)),
        0
    );
    assert_eq!(
        decoded.vcpus[0].apicv.virtual_apic.pending_vector(),
        Some(0x41)
    );
    let restored_apicv = Apicv::from_snapshot(&decoded.vcpus[0].apicv);
    assert_eq!(restored_apicv, Apicv::from_snapshot(&snapshot.vcpus[0].apicv));
    let restored_auto = AutoSched::from_snapshot(&decoded.vcpus[1].auto_sched);
    assert_eq!(restored_auto.state(), AutoApState::Halted);
    assert_eq!(decoded.vcpus[0].tsc_offset, 0x1000_0000_0000);
    assert_eq!(decoded.vcpus[1].tsc_offset, (-4096i64) as u64);
}

#[test]
fn encoding_is_deterministic_and_versioned() {
    let first = sample_snapshot().encode().expect("encodes");
    let second = sample_snapshot().encode().expect("encodes");
    assert_eq!(first, second);
    // Version field sits right after the magic.
    let version = u32::from_le_bytes(first[8..12].try_into().unwrap());
    assert_eq!(version, VERSION);
    // Trailer checksum covers the payload.
    let stored = u32::from_le_bytes(first[first.len() - 4..].try_into().unwrap());
    assert_eq!(fnv1a(&first[..first.len() - 4]), stored);
}

#[test]
fn corrupted_magic_checksum_and_version_are_rejected() {
    let bytes = sample_snapshot().encode().expect("encodes");
    let mut bad_magic = bytes.clone();
    bad_magic[0] ^= 0xFF;
    assert_eq!(
        WorldSnapshot::decode(&bad_magic),
        Err(SnapshotError::BadMagic)
    );
    let mut bad_checksum = bytes.clone();
    let middle = bad_checksum.len() / 2;
    bad_checksum[middle] ^= 0x01;
    assert_eq!(
        WorldSnapshot::decode(&bad_checksum),
        Err(SnapshotError::BadChecksum)
    );
    // Valid checksum but unsupported version.
    let mut bad_version = bytes.clone();
    let end = bad_version.len() - 4;
    bad_version[8..12].copy_from_slice(&(VERSION + 1).to_le_bytes());
    let checksum = fnv1a(&bad_version[..end]);
    bad_version[end..].copy_from_slice(&checksum.to_le_bytes());
    assert_eq!(
        WorldSnapshot::decode(&bad_version),
        Err(SnapshotError::UnsupportedVersion)
    );
}

#[test]
fn truncated_and_trailing_streams_are_rejected() {
    let bytes = sample_snapshot().encode().expect("encodes");
    assert_eq!(
        WorldSnapshot::decode(&bytes[..bytes.len() - 1]),
        Err(SnapshotError::BadChecksum)
    );
    assert_eq!(
        WorldSnapshot::decode(&bytes[..10]),
        Err(SnapshotError::Truncated)
    );
    // Payload cut inside the last record with a valid recomputed checksum.
    let mut cut = bytes[..bytes.len() - 4 - 10].to_vec();
    let checksum = fnv1a(&cut);
    cut.extend_from_slice(&checksum.to_le_bytes());
    assert_eq!(
        WorldSnapshot::decode(&cut),
        Err(SnapshotError::Truncated)
    );
    // Insert a byte before the checksum and recompute it: valid checksum,
    // extra byte left after the last record.
    let mut trailing = Vec::new();
    trailing.extend_from_slice(&bytes[..bytes.len() - 4]);
    trailing.push(0xEE);
    let checksum = fnv1a(&trailing);
    trailing.extend_from_slice(&checksum.to_le_bytes());
    assert_eq!(
        WorldSnapshot::decode(&trailing),
        Err(SnapshotError::TrailingBytes)
    );
}

#[test]
fn vcpu_bound_matches_the_per_world_limit() {
    assert_eq!(MAX_VCPUS, 32);
    let mut snapshot = sample_snapshot();
    let template = snapshot.vcpus[0].clone();
    snapshot.vcpus = core::iter::repeat(template)
        .take(MAX_VCPUS + 1)
        .collect();
    assert_eq!(snapshot.encode(), Err(SnapshotError::LimitExceeded));
}

#[test]
fn oversized_metadata_is_rejected_on_encode() {
    let mut snapshot = WorldSnapshot::new();
    snapshot.name = vec![b'a'; MAX_NAME + 1];
    assert_eq!(snapshot.encode(), Err(SnapshotError::LimitExceeded));
    let mut snapshot = WorldSnapshot::new();
    snapshot.cmdline = vec![b'c'; 300];
    assert_eq!(snapshot.encode(), Err(SnapshotError::LimitExceeded));
}
