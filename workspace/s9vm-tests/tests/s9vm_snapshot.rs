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
#[path = "../../kernel/src/s9vm/guest.rs"]
mod guest;
#[path = "../../kernel/src/s9vm/iommu.rs"]
mod iommu;
#[path = "../../kernel/src/s9vm/mmu.rs"]
mod mmu;
#[path = "../../kernel/src/s9vm/msr.rs"]
mod msr;
#[path = "../../kernel/src/s9vm/snapshot.rs"]
mod snapshot;

use ap_sched::{AutoApState, AutoSched};
use apic::{reg, LocalApic};
use apicv::{apic_reg, Apicv};
use guest::{GuestState, Segment};
use iommu::{
    DeviceId, DomainId, IommuDomainSnapshot, IommuEntry, IommuSnapshot, IommuStats, LeafSize,
};
use mmu::Perms;
use msr::MsrStateSnapshot;
use snapshot::{
    fnv1a, CpuStateSnapshot, DeviceState, FpuStateSnapshot, MemoryRegion, SegmentSnapshot,
    SnapshotError, VcpuSnapshot, WorldSnapshot, CPU_STATE_VERSION, MAGIC, MAX_FPU_IMAGE_BYTES,
    MAX_NAME, MAX_SNAPSHOT_BYTES, MAX_VCPUS, VERSION,
};
use strat9_abi::vmm::VmmRegs;

fn sample_cpu() -> CpuStateSnapshot {
    let mut state = GuestState::long_mode_64(0x4000, 0x8000, 0x9000);
    state.rax = 0x1111;
    state.rbx = 0x2222;
    state.r12 = 0x1212;
    state.r15 = 0x1515;
    state.rflags = 0x202 | (1 << 9);
    state.dr7 = 0x405;
    state.pat = 0x0007_0406_0007_0406;
    state.es = Segment {
        selector: 0x18,
        base: 0,
        limit: 0xFFFF_FFFF,
        access_rights: guest::data_access_rights(0) | guest::AR_DEFAULT_BIG | guest::AR_GRANULARITY,
    };
    state.cs = Segment {
        selector: 0x10,
        base: 0,
        limit: 0xFFFF_FFFF,
        access_rights: guest::long_code_access_rights(0) | guest::AR_GRANULARITY,
    };
    state.fs = Segment {
        selector: 0x33,
        base: 0x0000_7FFF_1234_DEF0,
        limit: 0x12345,
        access_rights: guest::data_access_rights(3) | guest::AR_GRANULARITY,
    };
    state.gs = Segment {
        selector: 0x2B,
        base: 0xFFFF_8000_0000_3000,
        limit: 0xFFFF_FFFF,
        access_rights: guest::data_access_rights(0) | guest::AR_GRANULARITY,
    };
    state.tr = Segment {
        selector: 0x28,
        base: 0x8000,
        limit: 0x67,
        access_rights: 0x8B,
    };
    state.ldtr = Segment::unusable();
    state.gdtr_base = 0x1_0000;
    state.gdtr_limit = 0xFF;
    state.idtr_base = 0x2_0000;
    state.idtr_limit = 0x7FF;
    state.sysenter_cs = 0x10;
    state.sysenter_esp = 0x7000;
    state.sysenter_eip = 0x5000;
    state.pending_debug_exceptions = 0x4000;
    state.interruptibility = 1;
    state.activity_state = 2;
    let mut cpu = CpuStateSnapshot::from_guest(&state);
    cpu.set_extended(sample_msr(&state), sample_fpu());
    cpu
}

fn sample_msr(state: &GuestState) -> MsrStateSnapshot {
    MsrStateSnapshot {
        efer: state.efer,
        pat: state.pat,
        star: (0x1B << 48) | (0x08 << 32),
        lstar: 0xFFFF_8000_0000_1000,
        cstar: 0xFFFF_8000_0000_2000,
        sfmask: 0x3F3F_D00,
        fs_base: state.fs.base,
        gs_base: state.gs.base,
        kernel_gs_base: 0xFFFF_8000_0000_4000,
        tsc_aux: 0x1234_5678,
        misc_enable: 0x40,
        sysenter_cs: u64::from(state.sysenter_cs),
        sysenter_esp: state.sysenter_esp,
        sysenter_eip: state.sysenter_eip,
        apic_base: 0x0000_0000_FEE0_0900,
    }
}

fn sample_fpu() -> FpuStateSnapshot {
    let mut image = vec![0u8; 576];
    for (index, byte) in image[..512].iter_mut().enumerate() {
        *byte = (index as u8).wrapping_mul(3) ^ 0x5A;
    }
    image[512..520].copy_from_slice(&0x7u64.to_le_bytes());
    FpuStateSnapshot {
        guest_xcr0: 0x7,
        image,
    }
}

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
                cpu: sample_cpu(),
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
                cpu: CpuStateSnapshot::from_guest(&GuestState::from_abi_regs(&VmmRegs {
                    abi_version: 7,
                    rip: 0xFFFF0,
                    cr0: 0x20,
                    cr4: 0x2000,
                    rflags: 2,
                    ..Default::default()
                })),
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
    // HPA is never serialized: decoded entries carry a zero placeholder and
    // the VM rebuilds the host mapping from guest memory on restore.
    let mut expected = snapshot.clone();
    for domain in &mut expected.iommu.domains {
        for entry in &mut domain.entries {
            entry.hpa = 0;
        }
    }
    assert_eq!(decoded, expected);
    let expected_iommu = expected.iommu.clone();
    assert_eq!(decoded.vcpus.len(), 2);
    assert_eq!(decoded.memory[0].data.len(), 4096);
    assert_eq!(decoded.memory[0].data[0x123], 0x23);
    assert_eq!(decoded.devices[0].data, b"device-blob");
    assert_eq!(decoded.iommu.domains[0].entries[1].size, LeafSize::Page2M);
    assert_eq!(decoded.iommu.passthrough, snapshot.iommu.passthrough);
    let mut other_hpa = snapshot.clone();
    other_hpa.iommu.domains[0].entries[0].hpa = 0x80_0000;
    assert_eq!(other_hpa.encode().expect("encodes"), bytes);
    // The decoded IOMMU snapshot rebuilds a working model.
    let model = iommu::IommuModel::from_snapshot(&decoded.iommu).expect("valid iommu");
    assert_eq!(model.snapshot(), expected_iommu);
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
fn snapshot_limit_matches_abi_and_enforces_exact_boundary() {
    assert_eq!(
        MAX_SNAPSHOT_BYTES as u64,
        strat9_abi::vmm::VMM_SNAPSHOT_MAX_BYTES
    );
    let empty = WorldSnapshot::new().encode().expect("empty encodes");
    let region_overhead = 8 + 4;
    let data_len = MAX_SNAPSHOT_BYTES - empty.len() - region_overhead;
    let make = |extra: usize| {
        let mut snapshot = WorldSnapshot::new();
        snapshot.memory.push(MemoryRegion {
            gpa: 0x1000,
            data: vec![0; data_len + extra],
        });
        snapshot
    };
    let max = make(0).encode().expect("exactly max encodes");
    assert_eq!(max.len(), MAX_SNAPSHOT_BYTES);
    assert!(max.len() as u64 <= strat9_abi::vmm::VMM_SNAPSHOT_MAX_BYTES);
    assert_eq!(WorldSnapshot::decode(&max), Ok(make(0)));
    assert_eq!(make(1).encode(), Err(SnapshotError::LimitExceeded));

    let mut over = max.clone();
    over.push(0);
    assert_eq!(
        WorldSnapshot::decode(&over),
        Err(SnapshotError::LimitExceeded)
    );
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


fn cpu_offset_ar_es() -> usize {
    // version(4) + 24 u64 registers + selector(2) + base(8) + limit(4)
    4 + 24 * 8 + 2 + 8 + 4
}

#[test]
fn cpu_state_dto_roundtrips_every_field() {
    let cpu = sample_cpu();
    let bytes = cpu.encode().expect("encodes");
    assert_eq!(u32::from_le_bytes(bytes[..4].try_into().unwrap()), CPU_STATE_VERSION);
    let decoded = CpuStateSnapshot::decode(&bytes).expect("decodes");
    assert_eq!(decoded, cpu);
    let expected_msr = sample_msr(&decoded.to_guest());
    assert_eq!(decoded.msr, expected_msr);
    assert_eq!(decoded.msr.star, expected_msr.star);
    assert_eq!(decoded.msr.lstar, expected_msr.lstar);
    assert_eq!(decoded.msr.cstar, expected_msr.cstar);
    assert_eq!(decoded.msr.sfmask, expected_msr.sfmask);
    assert_eq!(decoded.msr.gs_base, expected_msr.gs_base);
    assert_eq!(decoded.msr.kernel_gs_base, expected_msr.kernel_gs_base);
    assert_eq!(decoded.msr.tsc_aux, expected_msr.tsc_aux);
    assert_eq!(decoded.msr.misc_enable, expected_msr.misc_enable);
    assert_eq!(decoded.msr.apic_base, expected_msr.apic_base);
    assert_eq!(decoded.fpu, sample_fpu());
    assert_eq!(decoded.fpu.guest_xcr0, 0x7);
    assert_eq!(decoded.fpu.image[512..520], 0x7u64.to_le_bytes());
    let guest = decoded.to_guest();
    assert_eq!(guest.idtr_base, 0x2_0000);
    assert_eq!(guest.idtr_limit, 0x7FF);
    assert_eq!(guest.gdtr_base, 0x1_0000);
    assert_eq!(guest.gdtr_limit, 0xFF);
    assert_eq!(guest.cs.selector, 0x10);
    assert_eq!(guest.fs.base, 0x0000_7FFF_1234_DEF0);
    assert_eq!(guest.fs.limit, 0x12345);
    assert!(guest.ldtr.is_unusable());
    assert_eq!(guest.tr.selector, 0x28);
    assert_eq!(guest.tr.base, 0x8000);
    assert_eq!(guest.dr7, 0x405);
    assert_eq!(guest.pat, 0x0007_0406_0007_0406);
    assert_eq!(guest.sysenter_cs, 0x10);
    assert_eq!(guest.sysenter_esp, 0x7000);
    assert_eq!(guest.sysenter_eip, 0x5000);
    assert_eq!(guest.pending_debug_exceptions, 0x4000);
    assert_eq!(guest.interruptibility, 1);
    assert_eq!(guest.activity_state, 2);
    assert_eq!(guest.r12, 0x1212);
    assert_eq!(guest.r15, 0x1515);
}

#[test]
fn cpu_state_dto_rejects_truncation_trailing_and_version() {
    let bytes = sample_cpu().encode().expect("encodes");
    for len in 0..bytes.len() {
        assert_eq!(
            CpuStateSnapshot::decode(&bytes[..len]),
            Err(SnapshotError::Truncated),
            "length {len}"
        );
    }
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert_eq!(
        CpuStateSnapshot::decode(&trailing),
        Err(SnapshotError::TrailingBytes)
    );
    let mut bad_version = bytes.clone();
    bad_version[..4].copy_from_slice(&(CPU_STATE_VERSION + 1).to_le_bytes());
    assert_eq!(
        CpuStateSnapshot::decode(&bad_version),
        Err(SnapshotError::UnsupportedVersion)
    );
}

#[test]
fn cpu_state_dto_rejects_invalid_mutations() {
    let bytes = sample_cpu().encode().expect("encodes");
    let mut bad_ar = bytes.clone();
    let offset = cpu_offset_ar_es();
    bad_ar[offset + 3] |= 0x02;
    assert_eq!(
        CpuStateSnapshot::decode(&bad_ar),
        Err(SnapshotError::InvalidValue)
    );
    let mut bad_intr = bytes.clone();
    let intr_offset = bytes.len() - 8;
    bad_intr[intr_offset] = 0x10;
    assert_eq!(
        CpuStateSnapshot::decode(&bad_intr),
        Err(SnapshotError::InvalidValue)
    );
    let base = sample_cpu();
    let mut invalid = base.clone();
    invalid.rflags = 0x20;
    assert_eq!(invalid.encode(), Err(SnapshotError::InvalidValue));
    let mut invalid = base.clone();
    invalid.rflags = 0x2 | (1 << 3);
    assert_eq!(invalid.encode(), Err(SnapshotError::InvalidValue));
    let mut invalid = base.clone();
    invalid.interruptibility = 0x10;
    assert_eq!(invalid.encode(), Err(SnapshotError::InvalidValue));
    let mut invalid = base.clone();
    invalid.interruptibility = 0x3;
    assert_eq!(invalid.encode(), Err(SnapshotError::InvalidValue));
    let mut invalid = base.clone();
    invalid.interruptibility = 1;
    invalid.rflags = 0x2;
    assert_eq!(invalid.encode(), Err(SnapshotError::InvalidValue));
    let mut invalid = base.clone();
    invalid.activity_state = 4;
    assert_eq!(invalid.encode(), Err(SnapshotError::InvalidValue));
    let mut invalid = base.clone();
    invalid.tr.access_rights |= 1 << 20;
    assert_eq!(invalid.encode(), Err(SnapshotError::InvalidValue));
}

#[test]
fn cpu_state_dto_validates_cross_invariants() {
    let base = sample_cpu();
    // LME=1 with paging off and LMA=0 is a valid transient state.
    let mut transient = base.clone();
    transient.cr0 &= !(1 << 31);
    transient.efer &= !(1 << 10);
    transient.msr.efer = transient.efer;
    assert!(transient.encode().is_ok());
    // LMA=1 without paging is impossible.
    let mut invalid = base.clone();
    invalid.cr0 &= !(1 << 31);
    invalid.msr.efer = invalid.efer;
    assert_eq!(invalid.encode(), Err(SnapshotError::InvalidValue));
    // Long mode without PAE.
    let mut invalid = base.clone();
    invalid.cr4 &= !(1 << 5);
    assert_eq!(invalid.encode(), Err(SnapshotError::InvalidValue));
    // Long mode enable without LMA.
    let mut invalid = base.clone();
    invalid.efer &= !(1 << 10);
    invalid.msr.efer = invalid.efer;
    assert_eq!(invalid.encode(), Err(SnapshotError::InvalidValue));
    // Paging without protection.
    let mut invalid = base.clone();
    invalid.efer = 0;
    invalid.msr.efer = 0;
    invalid.cr0 &= !1;
    assert_eq!(invalid.encode(), Err(SnapshotError::InvalidValue));
    // LMA without LME.
    let mut invalid = base.clone();
    invalid.efer = (1 << 10) | (1 << 0);
    invalid.msr.efer = invalid.efer;
    assert_eq!(invalid.encode(), Err(SnapshotError::InvalidValue));
    // Reserved EFER bits.
    let mut invalid = base.clone();
    invalid.efer |= 1 << 12;
    invalid.msr.efer = invalid.efer;
    assert_eq!(invalid.encode(), Err(SnapshotError::InvalidValue));
    // MSR shadow out of sync with the guest EFER.
    let mut invalid = base;
    invalid.msr.efer = 0;
    assert_eq!(invalid.encode(), Err(SnapshotError::InvalidValue));
}

#[test]
fn fpu_and_msr_snapshot_validation_rejects_bad_values() {
    let base = sample_cpu();
    let mut invalid = base.clone();
    invalid.fpu.guest_xcr0 = 0x4; // AVX without SSE.
    assert_eq!(invalid.encode(), Err(SnapshotError::InvalidValue));
    let mut invalid = base.clone();
    invalid.fpu.guest_xcr0 = 0x100; // unsupported component.
    assert_eq!(invalid.encode(), Err(SnapshotError::InvalidValue));
    let mut invalid = base.clone();
    invalid.fpu.guest_xcr0 = 0; // follow host is allowed.
    assert!(invalid.encode().is_ok());
    let mut invalid = base.clone();
    invalid.fpu.image.truncate(500);
    assert_eq!(invalid.encode(), Err(SnapshotError::InvalidValue));
    let mut invalid = base.clone();
    invalid.fpu.image = vec![0; 513];
    assert_eq!(invalid.encode(), Err(SnapshotError::InvalidValue));
    let mut invalid = base.clone();
    invalid.fpu.image = vec![0; MAX_FPU_IMAGE_BYTES + 64];
    assert_eq!(invalid.encode(), Err(SnapshotError::InvalidValue));
    let mut invalid = base.clone();
    invalid.fpu.image[512..520].copy_from_slice(&0x100u64.to_le_bytes());
    assert_eq!(invalid.encode(), Err(SnapshotError::InvalidValue));
    let mut invalid = base.clone();
    invalid.msr.star = 1; // reserved low half.
    assert_eq!(invalid.encode(), Err(SnapshotError::InvalidValue));
    let mut invalid = base.clone();
    invalid.msr.lstar = 0x0000_8000_0000_0000; // non-canonical.
    assert_eq!(invalid.encode(), Err(SnapshotError::InvalidValue));
    let mut invalid = base.clone();
    invalid.msr.apic_base |= 1 << 9; // reserved APIC base bit.
    assert_eq!(invalid.encode(), Err(SnapshotError::InvalidValue));
    let mut invalid = base.clone();
    invalid.msr.kernel_gs_base = 0x0000_8000_0000_0000;
    assert_eq!(invalid.encode(), Err(SnapshotError::InvalidValue));
    let mut invalid = base;
    invalid.msr.tsc_aux = 1 << 40;
    assert_eq!(invalid.encode(), Err(SnapshotError::InvalidValue));

    // Truncated CPU DTO with every shorter prefix fails without panicking.
    let bytes = sample_cpu().encode().expect("encodes");
    for len in 0..bytes.len() {
        assert_eq!(
            CpuStateSnapshot::decode(&bytes[..len]),
            Err(SnapshotError::Truncated),
            "length {len}"
        );
    }
    // Corrupt FPU image length in the stream is rejected as a bound error.
    let mut oversized = bytes.clone();
    let mut cursor = 4 + 24 * 8 + 8 * (2 + 8 + 4 + 4) + 8 + 4 + 8 + 4 + 4 + 8 + 8;
    cursor += 15 * 8;
    cursor += 8; // guest_xcr0
    oversized[cursor..cursor + 4].copy_from_slice(&((MAX_FPU_IMAGE_BYTES as u32) + 64).to_le_bytes());
    assert_eq!(
        CpuStateSnapshot::decode(&oversized),
        Err(SnapshotError::LimitExceeded)
    );
    // Truncating the image bytes yields a clean truncation error.
    let mut short = bytes.clone();
    short[cursor..cursor + 4].copy_from_slice(&64u32.to_le_bytes());
    assert_eq!(
        CpuStateSnapshot::decode(&short),
        Err(SnapshotError::InvalidValue)
    );
}

#[test]
fn snapshot_carries_full_cpu_state_into_fresh_world() {
    let snapshot = sample_snapshot();
    let bytes = snapshot.encode().expect("encodes");
    let decoded = WorldSnapshot::decode(&bytes).expect("decodes");
    let cpu = &decoded.vcpus[0].cpu;
    let guest = cpu.to_guest();
    assert_eq!(guest.idtr_base, 0x2_0000);
    assert_eq!(guest.idtr_limit, 0x7FF);
    assert_eq!(guest.cs.selector, 0x10);
    assert_eq!(guest.tr.selector, 0x28);
    // A fresh world rebuilt only from ABI registers loses IDT/segments,
    // while the restored state preserves them.
    let regs_only = GuestState::from_abi_regs(&decoded.vcpus[0].regs);
    assert_ne!(regs_only.idtr_base, guest.idtr_base);
    assert_ne!(regs_only.tr.selector, guest.tr.selector);
    assert_ne!(regs_only.fs.base, guest.fs.base);
    // Mutating the segment access-rights field inside a full stream is
    // rejected (checksum recomputed to reach the CPU validation).
    let mut tampered = bytes.clone();
    // Locate the CPU block by its version and RAX prefix.
    let marker = [
        &CPU_STATE_VERSION.to_le_bytes()[..],
        &cpu.rax.to_le_bytes()[..],
        &cpu.rbx.to_le_bytes()[..],
        &cpu.rcx.to_le_bytes()[..],
        &cpu.rdx.to_le_bytes()[..],
        &cpu.rsi.to_le_bytes()[..],
        &cpu.rdi.to_le_bytes()[..],
        &cpu.rbp.to_le_bytes()[..],
        &cpu.r8.to_le_bytes()[..],
    ]
    .concat();
    let start = tampered
        .windows(marker.len())
        .position(|window| window == marker.as_slice())
        .expect("cpu record present");
    tampered[start + cpu_offset_ar_es() + 3] |= 0x02;
    let payload_len = tampered.len() - 4;
    let checksum = fnv1a(&tampered[..payload_len]);
    tampered[payload_len..].copy_from_slice(&checksum.to_le_bytes());
    assert_eq!(
        WorldSnapshot::decode(&tampered),
        Err(SnapshotError::InvalidValue)
    );
    // Segment DTO round-trips independently.
    let segment = SegmentSnapshot::from_segment(&guest.fs);
    assert_eq!(segment.to_segment(), guest.fs);
}
