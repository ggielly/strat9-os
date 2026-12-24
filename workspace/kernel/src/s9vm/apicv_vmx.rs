/*
 * This file is part of strat9-os.
 *
 * strat9-os is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * strat9-os is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with strat9-os. If not, see <https://www.gnu.org/licenses/>.
 *
 * Website: https://www.strat9-os.org
 * Repository: https://github.com/strat9-os/strat9-os
 *
 * Copyright (C) 2023-26 Guillaume Gielly
 */

//! Pure planner for the VT-x APICv control activation.
//!
//! Translates the detected CPU capability bits and the allowed-control masks
//! into the exact secondary processor-based control bits, pin-based control
//! bits and VMCS objects (virtual-APIC page, posted-interrupt descriptor)
//! required to activate APICv on hardware. Keeping the decision table pure
//! makes the activation logic testable on the host.

/// Secondary control: virtualize APIC accesses (APIC access page).
pub const SECONDARY_VIRTUALIZE_APIC_ACCESSES: u32 = 1 << 8;
/// Secondary control: APIC-register virtualization (virtual-APIC page).
pub const SECONDARY_APIC_REGISTER_VIRTUALIZATION: u32 = 1 << 9;
/// Secondary control: virtual-interrupt delivery (`VIRR -> VISR`).
pub const SECONDARY_VIRTUAL_INTERRUPT_DELIVERY: u32 = 1 << 10;
/// Secondary control: virtualize x2APIC mode.
pub const SECONDARY_VIRTUALIZE_X2APIC_MODE: u32 = 1 << 12;
/// Pin-based control: posted interrupts.
pub const PIN_POSTED_INTERRUPTS: u32 = 1 << 7;

/// Default posted-interrupt notification vector.
pub const NOTIFICATION_VECTOR: u8 = 0xFE;

/// Exact APICv controls and objects to program.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApicvVmxPlan {
    /// Secondary processor-based control bits.
    pub secondary: u32,
    /// Pin-based control bits.
    pub pin: u32,
    /// True when the virtual-APIC page must be allocated and programmed.
    pub virtual_apic_page: bool,
    /// True when the posted-interrupt descriptor must be allocated.
    pub posted_descriptor: bool,
    /// Notification vector programmed in the posted descriptor.
    pub notification_vector: u8,
}

impl ApicvVmxPlan {
    /// True when virtual APIC register virtualization is enabled.
    pub const fn apic_register_virtualization(&self) -> bool {
        self.secondary & SECONDARY_APIC_REGISTER_VIRTUALIZATION != 0
    }

    /// True when virtual interrupt delivery is enabled.
    pub const fn virtual_interrupt_delivery(&self) -> bool {
        self.secondary & SECONDARY_VIRTUAL_INTERRUPT_DELIVERY != 0
    }

    /// True when posted interrupts are enabled.
    pub const fn posted_interrupts(&self) -> bool {
        self.pin & PIN_POSTED_INTERRUPTS != 0
    }
}

/// Computes the APICv activation plan from capability bits and allowed masks.
///
/// Virtual-interrupt delivery requires APIC-register virtualization: if either
/// is absent or masked out by `secondary_allowed`, no APICv bit is planned.
/// Posted interrupts are added only when supported and allowed by
/// `pin_allowed` in addition to the virtual-APIC pair.
pub fn plan(
    apic_register_virt: bool,
    virtual_interrupt_delivery: bool,
    posted_interrupts: bool,
    secondary_allowed: u32,
    pin_allowed: u32,
) -> Option<ApicvVmxPlan> {
    let required = SECONDARY_APIC_REGISTER_VIRTUALIZATION
        | SECONDARY_VIRTUAL_INTERRUPT_DELIVERY;
    if !apic_register_virt || !virtual_interrupt_delivery {
        return None;
    }
    if secondary_allowed & required != required {
        return None;
    }
    let mut plan = ApicvVmxPlan {
        secondary: required,
        pin: 0,
        virtual_apic_page: true,
        posted_descriptor: false,
        notification_vector: NOTIFICATION_VECTOR,
    };
    if posted_interrupts && pin_allowed & PIN_POSTED_INTERRUPTS != 0 {
        plan.pin |= PIN_POSTED_INTERRUPTS;
        plan.posted_descriptor = true;
    }
    Some(plan)
}
