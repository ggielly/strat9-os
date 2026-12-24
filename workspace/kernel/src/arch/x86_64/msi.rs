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

//! MSI / MSI-X interrupt support for PCI devices (x86_64).
//!
//! MSI (Message Signalled Interrupts) bypass the I/O APIC entirely:
//! the device writes a message directly to the LAPIC's system bus.
//!
//! ## Reference
//! - PCI Local Bus Spec 3.0, §6.8
//! - Intel 64 and IA-32 SDM, Vol. 3A, §10.11

use crate::{arch::x86_64::pci::*, hardware::pci_client::PciDevice};

/// First vector handed out to MSI/MSI-X capable devices.
///
/// 0x30-0x3F stay reserved for the legacy PIC remap, 0xE0/0xF0/0xF1 for the
/// kernel IPIs. Devices must not derive their vector from
/// `interrupt_line`: several PCI functions share one INTx pin, so GPU and NIC
/// on the same line would be programmed on the same vector and one device's
/// interrupts would be dispatched to the other's handler.
const MSI_VECTOR_BASE: u8 = 0x40;
const MSI_VECTOR_END: u8 = 0xD0;

const MSI_VECTOR_COUNT: usize = (MSI_VECTOR_END - MSI_VECTOR_BASE) as usize;
const MSI_VECTOR_WORDS: usize = MSI_VECTOR_COUNT.div_ceil(64);
static MSI_VECTOR_BITS: [core::sync::atomic::AtomicU64; MSI_VECTOR_WORDS] =
    [const { core::sync::atomic::AtomicU64::new(0) }; MSI_VECTOR_WORDS];

/// Reserve a unique free MSI/MSI-X vector, or `None` when exhausted.
fn alloc_msi_vector() -> Option<u8> {
    use core::sync::atomic::Ordering;
    for (word_index, word) in MSI_VECTOR_BITS.iter().enumerate() {
        let base = word_index * 64;
        let remaining = MSI_VECTOR_COUNT.saturating_sub(base).min(64);
        if remaining == 0 {
            break;
        }
        let valid_mask = if remaining == 64 {
            u64::MAX
        } else {
            (1u64 << remaining) - 1
        };
        loop {
            let used = word.load(Ordering::Acquire);
            let free = !used & valid_mask;
            if free == 0 {
                break;
            }
            let bit = free.trailing_zeros() as usize;
            let bit_mask = 1u64 << bit;
            if word
                .compare_exchange_weak(
                    used,
                    used | bit_mask,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
            {
                return Some(MSI_VECTOR_BASE + (base + bit) as u8);
            }
        }
    }
    None
}

/// Legacy INTx vector derived from the PCI interrupt line.
fn legacy_intx_vector(irq_line: u8) -> u8 {
    if irq_line < 16 {
        0x20 + irq_line
    } else {
        irq_line
    }
}

/// True when interrupt remapping is both advertised and active.
///
/// P0 keeps the VT-d backend inactive, so this is `false` on real hardware;
/// the MSI path therefore refuses destination IDs that do not fit the 8-bit
/// MSI address field instead of silently truncating them.
fn interrupt_remapping_active() -> bool {
    crate::arch::iommu::interrupt_remapping_active()
}

/// Build the MSI message address for `lapic_id`.
///
/// Without interrupt remapping the destination APIC ID is encoded in bits
/// 19:12 of the message address, so IDs above 255 cannot be represented and
/// must not be truncated.
fn msi_message_address(lapic_id: u32) -> Option<u32> {
    if lapic_id <= 0xFF {
        Some(MSI_ADDR_BASE | (lapic_id << MSI_ADDR_DEST_SHIFT))
    } else if interrupt_remapping_active() {
        // With interrupt remapping the destination lives in the IRTE; the
        // message address is the standard base.
        Some(MSI_ADDR_BASE)
    } else {
        None
    }
}

/// Try to enable MSI on `pci_dev` with `vector`.
///
/// Returns `true` on success, `false` if MSI is not supported or
/// programming failed.  On success the device will deliver interrupts
/// via MSI instead of legacy INTx.
///
/// # Note
///
/// This does **not** clear the INTx_DISABLE bit in the PCI command
/// register.  The caller should set `COMMAND.INTx_DISABLE` after
/// enabling MSI to prevent the device from also asserting its legacy
/// interrupt pin.
fn enable_msi(pci_dev: &PciDevice, vector: u8) -> bool {
    let Some(cap) = pci_dev.msi_cap_offset() else {
        return false;
    };

    let ctrl = pci_dev.read_config_u16(cap + msi_cap::CONTROL);
    let addr64 = (ctrl & msi_ctrl::ADDR64) != 0;
    let lapic_id = crate::arch::x86_64::apic::lapic_id();

    // Message Address = 0xFEE0_0000 | (LAPIC ID << 12)
    let Some(msg_addr) = msi_message_address(lapic_id) else {
        log::warn!(
            "MSI: {:04x}:{:04x} wants APIC id {:#x} but MSI destinations are 8-bit \
             and interrupt remapping is unavailable; keeping INTx",
            pci_dev.vendor_id,
            pci_dev.device_id,
            lapic_id
        );
        return false;
    };

    // Message Data = vector (fixed delivery, edge-triggered)
    let msg_data = vector as u16;

    // Program the MSI registers (all 32-bit writes).
    pci_dev.write_config_u32(cap + msi_cap::ADDR_LOW, msg_addr);

    if addr64 {
        // 64-bit: upper addr at +8, data at +12
        pci_dev.write_config_u32(cap + msi_cap::ADDR_HIGH, 0);
        pci_dev.write_config_u16(cap + msi_cap::DATA + 4, msg_data);
    } else {
        // 32-bit: data at +8
        pci_dev.write_config_u16(cap + msi_cap::DATA, msg_data);
    }

    // Enable MSI: set bit 0 in the control register.
    // Keep Multi-Message Enable at 0 (single vector).
    let new_ctrl = ctrl & !msi_ctrl::MME_MASK | msi_ctrl::ENABLE;
    pci_dev.write_config_u16(cap + msi_cap::CONTROL, new_ctrl);

    // Verify that MSI Enable stuck; restore the original control word on
    // failure so a half-programmed capability is not left enabled.
    let verify = pci_dev.read_config_u16(cap + msi_cap::CONTROL);
    if verify & msi_ctrl::ENABLE == 0 {
        pci_dev.write_config_u16(cap + msi_cap::CONTROL, ctrl & !msi_ctrl::ENABLE);
        log::warn!(
            "MSI: enable bit did not stick on {:04x}:{:04x}",
            pci_dev.vendor_id,
            pci_dev.device_id
        );
        return false;
    }

    // Disable legacy INTx in the PCI command register so the device does
    // not assert its interrupt pin alongside the MSI message.
    let mut cmd = pci_dev.read_config_u16(config::COMMAND);
    cmd |= command::INTERRUPT_DISABLE;
    pci_dev.write_config_u16(config::COMMAND, cmd);

    log::info!(
        "MSI: enabled on {:04x}:{:04x} => vector {:#x} ({} addr)",
        pci_dev.vendor_id,
        pci_dev.device_id,
        vector,
        if addr64 { "64-bit" } else { "32-bit" },
    );
    true
}

/// Try to enable MSI-X on `pci_dev` with `vector` using the first table entry.
///
/// MSI-X requires access to the device's **BAR space** for the vector table.
/// This function maps the table BAR if not already mapped, programs the
/// first table entry with the MSI message address/data, then enables MSI-X.
///
/// Returns `true` on success, `false` if MSI-X is not supported or
/// programming failed.
///
/// # Safety
///
/// The caller must ensure that the BAR containing the MSI-X table is
/// already identity-mapped (or mapped via the kernel's phys-to-virt
/// window), otherwise the table writes will fault.
fn enable_msix(pci_dev: &PciDevice, vector: u8) -> bool {
    let Some(cap) = pci_dev.msix_cap_offset() else {
        return false;
    };

    let ctrl = pci_dev.read_config_u16(cap + msix_cap::CONTROL);
    // The TABLE_SIZE field is encoded as N-1 entries: a valid 1-entry table
    // reads as 0.  Do not reject it.
    let table_size = ((ctrl & msix_ctrl::TABLE_SIZE_MASK) as usize) + 1;

    // Parse Table BAR indicator + offset.
    let table_reg = pci_dev.read_config_u32(cap + msix_cap::TABLE);
    let bar_index = (table_reg & 0x7) as u8;
    let tbl_offset = (table_reg & 0xFFFF_FFF8) as u64;

    // Map the table BAR if needed.
    let bar = match pci_dev.read_bar(bar_index) {
        Some(bar) => bar,
        None => {
            log::warn!(
                "MSI-X: {:04x}:{:04x} table BAR {} invalid",
                pci_dev.vendor_id,
                pci_dev.device_id,
                bar_index
            );
            return false;
        }
    };

    let bar_phys = match bar {
        crate::hardware::pci_client::Bar::Memory32 { addr, .. } => addr as u64,
        crate::hardware::pci_client::Bar::Memory64 { addr, .. } => addr,
        _ => {
            log::warn!(
                "MSI-X: {:04x}:{:04x} table BAR is I/O space",
                pci_dev.vendor_id,
                pci_dev.device_id
            );
            return false;
        }
    };
    if tbl_offset & 0x7 != 0 {
        log::warn!(
            "MSI-X: {:04x}:{:04x} table offset {:#x} is not 8-byte aligned",
            pci_dev.vendor_id,
            pci_dev.device_id,
            tbl_offset
        );
        return false;
    }
    let Some(table_phys) = bar_phys.checked_add(tbl_offset) else {
        log::warn!(
            "MSI-X: {:04x}:{:04x} table address overflow",
            pci_dev.vendor_id,
            pci_dev.device_id
        );
        return false;
    };
    if table_phys.checked_add(0x1000).is_none() || table_phys & 0x3 != 0 {
        log::warn!(
            "MSI-X: {:04x}:{:04x} table address {:#x} is invalid",
            pci_dev.vendor_id,
            pci_dev.device_id,
            table_phys
        );
        return false;
    }

    let lapic_id = crate::arch::x86_64::apic::lapic_id();
    let Some(msg_addr) = msi_message_address(lapic_id) else {
        log::warn!(
            "MSI-X: {:04x}:{:04x} wants APIC id {:#x} but MSI destinations are 8-bit \
             and interrupt remapping is unavailable; keeping INTx",
            pci_dev.vendor_id,
            pci_dev.device_id,
            lapic_id
        );
        return false;
    };
    let msg_data = vector as u32; // bits 7:0 = vector

    // Mask the function and disable MSI-X while rewriting the table entry.
    let disabled = (ctrl & !msix_ctrl::ENABLE) | msix_ctrl::FUNC_MASK;
    pci_dev.write_config_u16(cap + msix_cap::CONTROL, disabled);

    // Ensure the BAR + table region is mapped in the direct map.
    crate::memory::paging::ensure_identity_map_range(table_phys, 0x1000);
    let table_virt = crate::memory::phys_to_virt(table_phys) as *mut u32;

    // Program the first MSI-X table entry (16 bytes per entry).
    // Entry layout: [addr_lo:32, addr_hi:32, data:32, ctrl:32]
    // SAFETY: the table page is identity-mapped and 4-byte aligned.
    unsafe {
        core::ptr::write_volatile(table_virt, msg_addr);
        core::ptr::write_volatile(table_virt.add(1), 0u32);
        core::ptr::write_volatile(table_virt.add(2), msg_data);
        // Masked until the capability is enabled.
        core::ptr::write_volatile(table_virt.add(3), 1u32);
    }
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);

    // Enable MSI-X and unmask the function.
    let new_ctrl = (ctrl & !msix_ctrl::FUNC_MASK) | msix_ctrl::ENABLE;
    pci_dev.write_config_u16(cap + msix_cap::CONTROL, new_ctrl);
    let verify = pci_dev.read_config_u16(cap + msix_cap::CONTROL);
    if verify & msix_ctrl::ENABLE == 0 {
        pci_dev.write_config_u16(cap + msix_cap::CONTROL, ctrl & !msix_ctrl::ENABLE);
        log::warn!(
            "MSI-X: enable bit did not stick on {:04x}:{:04x}",
            pci_dev.vendor_id,
            pci_dev.device_id
        );
        return false;
    }
    // Unmask entry 0 only after the capability is live.
    // SAFETY: same mapped table page as above.
    unsafe {
        core::ptr::write_volatile(table_virt.add(3), 0u32);
    }
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);

    // Disable legacy INTx.
    let mut cmd = pci_dev.read_config_u16(config::COMMAND);
    cmd |= command::INTERRUPT_DISABLE;
    pci_dev.write_config_u16(config::COMMAND, cmd);

    log::info!(
        "MSI-X: enabled on {:04x}:{:04x} => vector {:#x} ({} entries, table BAR{}+{:#x})",
        pci_dev.vendor_id,
        pci_dev.device_id,
        vector,
        table_size,
        bar_index,
        tbl_offset,
    );
    true
}

/// Probe a PCI device and enable the best available interrupt mode.
///
/// Priority: **MSI-X** => **MSI** => **INTx** (legacy I/O APIC routing).
///
/// `vector` is the IDT vector to associate with the interrupt
/// (typically `PIC1_OFFSET + irq` for legacy IRQs, or a free vector
/// for MSI/MSI-X).
///
/// Returns `(irq_line, vector)` suitable for `register_nic_irq()`.
/// When MSI/MSI-X is active the `irq_line` value is only used for EOI
/// in the no-APIC fallback path (which MSI requires APIC, so the value
/// is cosmetic).
pub fn probe_and_enable(pci_dev: &PciDevice, prefer_msix: bool) -> (u8, u8) {
    let irq_line = pci_dev.interrupt_line;
    // Never derive the vector from interrupt_line : INTx pins are shared, so
    // two devices on the same line would land on one IDT entry.
    let Some(vector) = alloc_msi_vector() else {
        log::warn!(
            "MSI/MSI-X: vector pool exhausted on {:04x}:{:04x}, falling back to INTx IRQ {}",
            pci_dev.vendor_id,
            pci_dev.device_id,
            irq_line,
        );
        return (irq_line, legacy_intx_vector(irq_line));
    };

    // 1. Try MSI-X first (if preferred and available).
    if prefer_msix && enable_msix(pci_dev, vector) {
        return (irq_line, vector);
    }

    // 2. Try MSI.
    if enable_msi(pci_dev, vector) {
        return (irq_line, vector);
    }

    // 3. Fall back to INTx : caller must route via I/O APIC. The vector was
    // not programmed on the device, so the caller derives its own.
    log::info!(
        "MSI/MSI-X unavailable on {:04x}:{:04x}, falling back to INTx IRQ {}",
        pci_dev.vendor_id,
        pci_dev.device_id,
        irq_line,
    );
    (irq_line, legacy_intx_vector(irq_line))
}
