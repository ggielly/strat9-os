//! L2: guest SMP IPI delivery across local APICs (pure kernel models).
//!
//! Covers ICR queueing in the local APIC, the `SmpController` state machine
//! for fixed/NMI/INIT/STARTUP deliveries and injection into the target local
//! APICs.

#[path = "../../kernel/src/s9vm/ap_sched.rs"]
mod ap_sched;
#[path = "../../kernel/src/s9vm/apic.rs"]
mod apic;
#[path = "../../kernel/src/s9vm/smp.rs"]
mod smp;
#[path = "../../kernel/src/s9vm/smp_ipi.rs"]
mod smp_ipi;

use ap_sched::AutoSched;
use apic::{delivery, reg, shorthand, x2apic, LocalApic};
use smp::{SmpController, VCpuState, DEFAULT_TSC_HZ};
use smp_ipi::{apply_apic_action, decode_icr, IpiAction};

const TSC_HZ: u64 = DEFAULT_TSC_HZ;

fn controller() -> SmpController {
    SmpController::with_lapic_ids(TSC_HZ, &[0, 1])
}

fn apics() -> [LocalApic; 2] {
    [LocalApic::new(0), LocalApic::new(1)]
}

fn icr_low(delivery_mode: u32, vector: u32, shorthand_bits: u32) -> (u32, u32) {
    (
        vector | (delivery_mode << 8) | (shorthand_bits << 18),
        0,
    )
}

#[test]
fn icr_writes_are_queued_for_external_delivery_but_not_self() {
    let mut apic = LocalApic::new(1);
    // Self-shorthand fixed IPI is delivered locally, not queued.
    apic.mmio_write(reg::ICR_LOW, (shorthand::SELF << 18) | 0x55);
    assert_eq!(apic.take_pending_ipi(), None);
    assert_eq!(apic.pending_vector(), Some(0x55));
    // External physical fixed IPI is queued with its destination.
    apic.mmio_write(reg::ICR_HIGH, 0u32);
    apic.mmio_write(reg::ICR_LOW, 0x42);
    assert_eq!(apic.take_pending_ipi(), Some((0x42, 0)));
    // x2APIC ICR write carries the destination in the upper dword.
    assert!(apic.x2apic_write(x2apic::ICR, (1u64 << 56) | 0x33));
    assert_eq!(apic.take_pending_ipi(), Some((0x33, 1 << 24)));
}

#[test]
fn fixed_ipi_physical_destination_targets_only_that_apic() {
    let mut smp = controller();
    let mut apics = apics();
    let (low, high) = (0x42u32, 1u32 << 24);
    let actions = decode_icr(&mut smp, 0, low, high, 0);
    assert_eq!(actions.len(), 1);
    let action = actions.get(0).unwrap();
    assert_eq!(action, IpiAction::Inject { target: 1, vector: 0x42 });
    assert!(apply_apic_action(action, &mut apics));
    assert_eq!(apics[0].pending_vector(), None);
    assert_eq!(apics[1].pending_vector(), Some(0x42));
}

#[test]
fn fixed_ipi_broadcast_excluding_self_reaches_the_other_vcpu() {
    let mut smp = controller();
    let mut apics = apics();
    let (low, high) = icr_low(delivery::FIXED, 0x41, shorthand::ALL_EXCLUDING_SELF);
    let actions = decode_icr(&mut smp, 0, low, high, 0);
    assert_eq!(actions.len(), 1);
    assert_eq!(
        actions.get(0),
        Some(IpiAction::Inject {
            target: 1,
            vector: 0x41
        })
    );
    for action in actions.iter() {
        apply_apic_action(action, &mut apics);
    }
    assert_eq!(apics[0].pending_vector(), None);
    assert_eq!(apics[1].pending_vector(), Some(0x41));
}

#[test]
fn nmi_is_an_action_and_not_an_apic_vector() {
    let mut smp = controller();
    let mut apics = apics();
    let (low, high) = icr_low(delivery::NMI, 0, shorthand::NO_SHORTHAND);
    let actions = decode_icr(&mut smp, 0, low, high | (1 << 24), 0);
    assert_eq!(actions.len(), 1);
    assert_eq!(actions.get(0), Some(IpiAction::Nmi { target: 1 }));
    assert!(!apply_apic_action(actions.get(0).unwrap(), &mut apics));
    assert_eq!(apics[1].pending_vector(), None);
}

#[test]
fn sipi_without_init_is_rejected() {
    let mut smp = controller();
    let (low, high) = icr_low(delivery::STARTUP, 0x08, shorthand::NO_SHORTHAND);
    let actions = decode_icr(&mut smp, 0, low, high | (1 << 24), 0);
    assert!(actions.is_empty());
    assert_eq!(smp.state(1), Some(VCpuState::Offline));
}

#[test]
fn init_then_startup_resets_apic_and_enters_real_mode_vector() {
    let mut smp = controller();
    let mut apics = apics();
    // Program some state on APIC 1 that INIT must reset.
    apics[1].mmio_write(reg::TPR, 0x90);
    apics[1].inject(0xB0);
    assert!(apics[1].pending_vector().is_some());

    let (init_low, init_high) = icr_low(delivery::INIT, 0, shorthand::NO_SHORTHAND);
    let init_low = init_low | (1 << 14);
    let init_high = init_high | (1 << 24);
    let init = decode_icr(&mut smp, 0, init_low, init_high, 0);
    assert_eq!(init.len(), 1);
    assert_eq!(
        init.get(0),
        Some(IpiAction::Init {
            target: 1,
            level_assert: true
        })
    );
    assert_eq!(smp.state(1), Some(VCpuState::WaitForSipi));
    assert!(apply_apic_action(init.get(0).unwrap(), &mut apics));
    assert_eq!(apics[1].apic_id(), 1);
    assert_eq!(apics[1].tpr(), 0);
    assert_eq!(apics[1].pending_vector(), None);

    let (startup_low, startup_high) =
        icr_low(delivery::STARTUP, 0x08, shorthand::NO_SHORTHAND);
    let startup = decode_icr(
        &mut smp,
        0,
        startup_low,
        startup_high | (1 << 24),
        0,
    );
    assert_eq!(startup.len(), 1);
    assert_eq!(
        startup.get(0),
        Some(IpiAction::Startup {
            target: 1,
            vector: 0x08
        })
    );
    assert_eq!(smp.state(1), Some(VCpuState::Running));
    assert_eq!(smp::sipi_vector_address(0x08), 0x0000_8000);
}

#[test]
fn init_to_self_is_ignored() {
    let mut smp = controller();
    let (low, high) = icr_low(delivery::INIT, 0, shorthand::NO_SHORTHAND);
    let actions = decode_icr(&mut smp, 0, low | (1 << 14), high, 0);
    assert!(actions.is_empty());
    assert_eq!(smp.state(0), Some(VCpuState::Running));
}

#[test]
fn sipi_starts_autonomous_ap_and_hardware_ipi_wakes_it_after_hlt() {
    let mut smp = controller();
    let mut apics = apics();
    let mut ap = AutoSched::disabled();
    let mut bsp = AutoSched::disabled();
    // BSP sends INIT then STARTUP 0x08 to AP 1.
    let (mut low, mut high) = icr_low(delivery::INIT, 0, shorthand::NO_SHORTHAND);
    low |= 1 << 14;
    high |= 1 << 24;
    let init = decode_icr(&mut smp, 0, low, high, 0);
    for action in init.iter() {
        if matches!(
            action,
            IpiAction::Init {
                target: 1,
                level_assert: true
            }
        ) {
            ap.init();
        }
        apply_apic_action(action, &mut apics);
    }
    assert!(!ap.should_auto_run());
    let (low, high) = icr_low(delivery::STARTUP, 0x08, shorthand::NO_SHORTHAND);
    let startup = decode_icr(&mut smp, 0, low, high | (1 << 24), 0);
    for action in startup.iter() {
        if matches!(action, IpiAction::Startup { target: 1, vector: 0x08 }) {
            ap.start();
        }
        apply_apic_action(action, &mut apics);
    }
    assert!(ap.should_auto_run(), "STARTUP arms the autonomous AP loop");
    assert!(!bsp.is_autonomous());
    ap.begin_run();
    assert_eq!(ap.auto_runs(), 1);
    // The AP reaches its idle loop and halts: the kernel absorbs the HLT.
    assert!(ap.on_halt());
    assert!(ap.pending_halt());
    // The BSP sends a fixed IPI (vector 0x40) through the local APIC.
    let actions = decode_icr(&mut smp, 0, 0x40, 1 << 24, 1);
    for action in actions.iter() {
        apply_apic_action(action, &mut apics);
        if let IpiAction::Inject { target: 1, .. } = action {
            assert!(ap.on_interrupt(), "IPI wakes the halted AP");
        }
    }
    assert_eq!(apics[1].pending_vector(), Some(0x40));
    assert!(ap.should_auto_run());
    ap.begin_run();
    assert_eq!(ap.wakeups(), 1);
    assert_eq!(ap.suppressed_halts(), 1);
    assert_eq!(ap.auto_runs(), 2);
}

#[test]
fn self_shorthand_fixed_is_injected_directly_by_the_apic() {
    let mut smp = controller();
    let (low, high) = icr_low(delivery::FIXED, 0x60, shorthand::SELF);
    let actions = decode_icr(&mut smp, 0, low, high, 0);
    assert_eq!(actions.len(), 1);
    assert_eq!(
        actions.get(0),
        Some(IpiAction::Inject {
            target: 0,
            vector: 0x60
        })
    );
    let mut apic = LocalApic::new(0);
    apic.mmio_write(reg::ICR_LOW, low);
    assert_eq!(apic.pending_vector(), Some(0x60));
}
