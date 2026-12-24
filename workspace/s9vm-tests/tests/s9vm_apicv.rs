//! L2: APICv / posted interrupt pure model.
//!
//! Exercises the kernel `apicv` module verbatim: virtual-APIC page semantics,
//! priority-based virtual interrupt delivery, EOI-exit bitmap, and the posted
//! interrupt descriptor PIR -> IRR notification path.

#[path = "../../kernel/src/s9vm/apicv.rs"]
mod apicv;

use apicv::{
    apic_reg, Apicv, EoiOutcome, PostOutcome, PostedInterruptDescriptor, VirtualApic,
    DEFAULT_NOTIFICATION_VECTOR, POSTED_DESCRIPTOR_SIZE, SVR_DEFAULT, VIRTUAL_APIC_SIZE,
};

#[test]
fn virtual_apic_page_initializes_architectural_registers() {
    let apic = VirtualApic::new(3);
    assert_eq!(apic.page().len(), VIRTUAL_APIC_SIZE);
    assert_eq!(apic.id(), 3);
    assert_eq!(apic.read(apic_reg::ID, 4), 3 << 24);
    assert_eq!(apic.read(apic_reg::VERSION, 4), apicv::VERSION_VALUE);
    assert_eq!(apic.svr(), SVR_DEFAULT);
    assert!(apic.enabled());
    // TPR is the low byte of the page at its architectural offset.
    let mut page = apic.clone();
    assert!(!page.write(apic_reg::TPR, 4, 0x40));
    assert_eq!(page.tpr(), 0x40);
    assert_eq!(page.page()[apic_reg::TPR], 0x40);
    // SVR write masks to 9 bits.
    page.write(apic_reg::SVR, 4, 0xFFFF_FFFF);
    assert_eq!(page.svr(), 0x1FF);
}

#[test]
fn virtual_irr_to_isr_delivery_honors_ppr_and_svr() {
    let mut apic = VirtualApic::new(0);
    apic.inject(0x60);
    apic.inject(0x52);
    // Priority order: lowest vector class above PPR wins.
    assert_eq!(apic.pending_vector(), Some(0x52));
    assert_eq!(apic.deliver(true), Some(0x52));
    assert_eq!(apic.deliver(true), Some(0x60));
    assert_eq!(apic.ppr(), 0x60);
    assert_eq!(apic.deliver(true), None);
    // EOI clears VISR highest bit first and restores PPR.
    assert_eq!(apic.acknowledge_eoi(), Some(0x60));
    assert_eq!(apic.acknowledge_eoi(), Some(0x52));
    assert_eq!(apic.acknowledge_eoi(), None);
    assert_eq!(apic.ppr(), 0);
}

#[test]
fn virtual_delivery_is_blocked_by_tpr_disable_and_interruptibility() {
    let mut apic = VirtualApic::new(0);
    apic.inject(0x50);
    assert_eq!(apic.deliver(false), None, "guest not interruptible");
    apic.write(apic_reg::TPR, 4, 0x60);
    assert_eq!(apic.deliver(true), None, "vector class below TPR");
    apic.write(apic_reg::TPR, 4, 0x40);
    assert_eq!(apic.deliver(true), Some(0x50));
    // Disabling SVR blocks any further delivery.
    let mut disabled = VirtualApic::new(0);
    disabled.inject(0x50);
    disabled.write(apic_reg::SVR, 4, 0);
    assert_eq!(disabled.deliver(true), None);
}

#[test]
fn posted_descriptor_layout_and_idempotent_posting() {
    let mut desc = PostedInterruptDescriptor::new(0x44, 2);
    assert_eq!(desc.pending_count(), 0);
    assert!(!desc.needs_notification());
    assert!(desc.post(0x41));
    assert!(!desc.post(0x41), "duplicate vector is idempotent");
    assert!(desc.post(0x70));
    assert_eq!(desc.pending_count(), 2);
    assert!(desc.needs_notification());
    let bytes = desc.encode();
    assert_eq!(bytes.len(), POSTED_DESCRIPTOR_SIZE);
    assert_eq!(&bytes[40..41], &[0x44]);
    assert_eq!(&bytes[42..43], &[2]);
    assert_eq!(PostedInterruptDescriptor::decode(&bytes), Some(desc));
    assert_eq!(PostedInterruptDescriptor::decode(&bytes[..63]), None);
    // Rejected vectors never set PIR bits.
    assert!(!desc.post(0));
    assert!(!desc.post(0xFF));
    // SN suppresses notifications without losing pending bits.
    desc.set_suppress_notifications(true);
    assert!(!desc.needs_notification());
    assert_eq!(desc.pending_count(), 2);
}

#[test]
fn notification_moves_pir_bits_into_virtual_irr() {
    let mut apicv = Apicv::new(1);
    assert_eq!(apicv.posted.notification_vector, DEFAULT_NOTIFICATION_VECTOR);
    assert_eq!(apicv.post_interrupt(0x62), PostOutcome::Posted);
    assert_eq!(apicv.post_interrupt(0x62), PostOutcome::AlreadyPending);
    assert_eq!(apicv.post_interrupt(0x00), PostOutcome::Rejected);
    assert_eq!(apicv.pending_count(), 1);
    // A different notification vector leaves the PIR untouched.
    assert_eq!(apicv.handle_notification(0xFD), 0);
    assert_eq!(apicv.posted.pending_count(), 1);
    // The configured notification vector moves PIR -> VIRR and clears PIR.
    assert_eq!(apicv.handle_notification(DEFAULT_NOTIFICATION_VECTOR), 1);
    assert_eq!(apicv.posted.pending_count(), 0);
    assert_eq!(apicv.virtual_apic.pending_vector(), Some(0x62));
    assert_eq!(apicv.evaluate_delivery(true), Some(0x62));
    assert_eq!(apicv.evaluate_delivery(true), None);
    // Posted PON counts notifications handled.
    assert_eq!(apicv.posted.pon, 1);
}

#[test]
fn posted_interrupt_with_suppressed_notification_stays_pending() {
    let mut apicv = Apicv::new(1);
    apicv.posted.set_suppress_notifications(true);
    assert_eq!(apicv.post_interrupt(0x55), PostOutcome::Posted);
    assert!(!apicv.posted.needs_notification());
    assert_eq!(apicv.pending_count(), 1);
    // Notification processing still moves the pending bit.
    assert_eq!(apicv.handle_notification(DEFAULT_NOTIFICATION_VECTOR), 1);
    assert_eq!(apicv.pending_count(), 1);
    assert_eq!(apicv.virtual_apic.pending_vector(), Some(0x55));
}

#[test]
fn eoi_clears_isr_and_reports_eoi_exit_bitmap() {
    let mut apicv = Apicv::new(0);
    apicv.set_eoi_exit(0x61, true);
    apicv.virtual_apic.inject(0x61);
    assert_eq!(apicv.evaluate_delivery(true), Some(0x61));
    let outcome = apicv.write(apic_reg::EOI, 4, 0);
    assert_eq!(
        outcome,
        EoiOutcome {
            vector: Some(0x61),
            exit_required: true
        }
    );
    // A vector without an EOI-exit bit does not request an exit.
    apicv.virtual_apic.inject(0x40);
    assert_eq!(apicv.evaluate_delivery(true), Some(0x40));
    let outcome = apicv.write(apic_reg::EOI, 4, 0);
    assert_eq!(outcome.vector, Some(0x40));
    assert!(!outcome.exit_required);
    // Non-EOI writes never exit.
    let outcome = apicv.write(apic_reg::TPR, 4, 0x10);
    assert!(!outcome.exit_required);
    assert_eq!(apicv.tpr(), 0x10);
}
