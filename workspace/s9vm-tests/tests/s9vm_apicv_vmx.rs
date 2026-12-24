//! L2: pure APICv VMX control planner.
#[path = "../../kernel/src/s9vm/apicv_vmx.rs"]
mod apicv_vmx;

use apicv_vmx::{
    plan, PIN_POSTED_INTERRUPTS, SECONDARY_APIC_REGISTER_VIRTUALIZATION,
    SECONDARY_VIRTUAL_INTERRUPT_DELIVERY,
};

#[test]
fn full_apicv_plan_sets_both_secondary_controls_and_posted_interrupts() {
    let planned = plan(
        true,
        true,
        true,
        SECONDARY_APIC_REGISTER_VIRTUALIZATION | SECONDARY_VIRTUAL_INTERRUPT_DELIVERY | 0x1,
        PIN_POSTED_INTERRUPTS | 0x1,
    )
    .expect("APICv plan");
    assert_eq!(
        planned.secondary,
        SECONDARY_APIC_REGISTER_VIRTUALIZATION | SECONDARY_VIRTUAL_INTERRUPT_DELIVERY
    );
    assert_eq!(planned.pin, PIN_POSTED_INTERRUPTS);
    assert!(planned.apic_register_virtualization());
    assert!(planned.virtual_interrupt_delivery());
    assert!(planned.posted_interrupts());
    assert!(planned.virtual_apic_page);
    assert!(planned.posted_descriptor);
    assert_eq!(planned.notification_vector, 0xFE);
}

#[test]
fn posted_interrupts_are_optional_but_require_virtual_delivery() {
    let planned = plan(
        true,
        true,
        false,
        SECONDARY_APIC_REGISTER_VIRTUALIZATION | SECONDARY_VIRTUAL_INTERRUPT_DELIVERY,
        PIN_POSTED_INTERRUPTS,
    )
    .expect("APICv without posted interrupts");
    assert_eq!(planned.pin, 0);
    assert!(!planned.posted_interrupts());
    assert!(planned.virtual_apic_page);
    assert!(!planned.posted_descriptor);

    // Posted interrupt bit refused by the allowed mask.
    let planned = plan(
        true,
        true,
        true,
        SECONDARY_APIC_REGISTER_VIRTUALIZATION | SECONDARY_VIRTUAL_INTERRUPT_DELIVERY,
        0,
    )
    .expect("APICv without posted allowed");
    assert!(!planned.posted_interrupts());
    assert!(!planned.posted_descriptor);
}

#[test]
fn partial_capability_or_masked_control_disables_apicv() {
    assert_eq!(
        plan(
            true,
            false,
            true,
            SECONDARY_APIC_REGISTER_VIRTUALIZATION | SECONDARY_VIRTUAL_INTERRUPT_DELIVERY,
            PIN_POSTED_INTERRUPTS
        ),
        None
    );
    assert_eq!(
        plan(
            false,
            true,
            true,
            SECONDARY_APIC_REGISTER_VIRTUALIZATION | SECONDARY_VIRTUAL_INTERRUPT_DELIVERY,
            PIN_POSTED_INTERRUPTS
        ),
        None
    );
    // Both supported but one masked out by the host allowed MSR.
    assert_eq!(
        plan(
            true,
            true,
            true,
            SECONDARY_APIC_REGISTER_VIRTUALIZATION,
            PIN_POSTED_INTERRUPTS
        ),
        None
    );
}
