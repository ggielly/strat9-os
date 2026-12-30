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

//! Kernel adapter for the `e1000` crate (legacy 8254x family).
//!
//! Thin shim around the shared `KernelE1000Adapter`; only the device-ID
//! list and driver name differ from the e1000e variant.

use super::{
    common::{probe_e1000_pci, KernelDma, KernelE1000Adapter},
    register_device, set_nic_device,
};
use crate::{
    arch::{ioapic, msi},
    hardware::{iommu::Sbdf, pci_client as pci},
    serial_println,
};
use e1000::E1000Nic;

const LEGACY_E1000_IDS: &[u16] = &[pci::intel_eth::E1000_82540EM, pci::intel_eth::E1000_82545EM];

pub fn init() {
    while init_one() {}
}

fn init_one() -> bool {
    let Some(probe) = probe_e1000_pci(LEGACY_E1000_IDS) else {
        return false;
    };

    log::info!(
        "E1000: PCI {:04x}:{:04x} at {:?}",
        probe.pci_dev.vendor_id,
        probe.pci_dev.device_id,
        probe.pci_dev.address
    );

    let handle = match probe.pci_dev.claim("e1000") {
        Ok(handle) => handle,
        Err(_) => return true,
    };

    if let Some(bar) = probe.pci_dev.read_bar(0).or_else(|| probe.pci_dev.read_bar(1)) {
        let (base, kind) = match bar {
            pci::Bar::Io { port } => (port as u64, crate::hardware::device::BarKind::Io),
            pci::Bar::Memory32 { addr, .. } => {
                (addr as u64, crate::hardware::device::BarKind::Memory32)
            }
            pci::Bar::Memory64 { addr, .. } => {
                (addr, crate::hardware::device::BarKind::Memory64)
            }
        };
        if handle.claim_bar(0, base, 0x2_0000, kind).is_err() {
            log::error!("E1000: BAR resource conflict");
            handle.fail();
            return true;
        }
    }

    let sbdf = Sbdf::new(
        0,
        probe.pci_dev.address.bus,
        probe.pci_dev.address.device,
        probe.pci_dev.address.function,
    );
    let dma = KernelDma::for_sbdf(sbdf);
    if let Some(domain) = crate::hardware::iommu::find_domain(sbdf) {
        handle.claim_iommu_domain(domain.id().0 as u32);
    }

    let mut init_ok = None;
    for attempt in 0..2 {
        log::info!(
            "E1000: init attempt {} mmio_phys={:#x} mmio_virt={:#x}",
            attempt + 1,
            probe.mmio_phys,
            probe.mmio_virt
        );
        match E1000Nic::init(probe.mmio_virt, &dma) {
            Ok(nic) => {
                log::info!("E1000: core init ok on attempt {}", attempt + 1);
                init_ok = Some(nic);
                break;
            }
            Err(e) => {
                log::warn!("E1000: core init attempt {} failed: {}", attempt + 1, e);
                if attempt == 0 {
                    let mut cmd_retry = probe.pci_dev.read_config_u16(pci::config::COMMAND);
                    cmd_retry |= pci::command::BUS_MASTER | pci::command::MEMORY_SPACE;
                    cmd_retry &= !pci::command::INTERRUPT_DISABLE;
                    probe
                        .pci_dev
                        .write_config_u16(pci::config::COMMAND, cmd_retry);
                    continue;
                }
                log::error!("E1000: init failed: {}", e);
            }
        }
    }

    if let Some(nic) = init_ok {
        let mac = nic.mac_address();
        serial_println!(
            "[E1000] Device initialized: MAC {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            mac[0],
            mac[1],
            mac[2],
            mac[3],
            mac[4],
            mac[5]
        );
        let dev = KernelE1000Adapter::new(nic, "e1000", sbdf);
        let iface = register_device(dev.clone());

        #[cfg(target_arch = "x86_64")]
        let (irq, vector) = msi::probe_and_enable(&probe.pci_dev, false);
        #[cfg(target_arch = "riscv64")]
        let (irq, vector) = (0, 0);

        #[cfg(target_arch = "riscv64")]
        {
            let _ = (irq, vector);
            set_nic_device(dev, 0);
        }
        #[cfg(target_arch = "x86_64")]
        if irq == 0 || irq == 0xFF {
            log::warn!(
                "[E1000] {}: no valid IRQ line, running in polling mode",
                iface
            );
        } else if cfg!(target_arch = "x86_64") {
            let cmd = probe.pci_dev.read_config_u16(pci::config::COMMAND);
            let msi_active = (cmd & pci::command::INTERRUPT_DISABLE) != 0;
            handle.claim_irq(irq);
            if msi_active {
                handle.claim_msix(1);
            }

            if !msi_active {
                ioapic::route_nic_irq(irq, vector);
                log::info!(
                    "[E1000] {}: INTx IRQ {} => vector {:#x}",
                    iface,
                    irq,
                    vector
                );
                crate::arch::idt::register_nic_irq(irq);
            } else {
                log::info!("[E1000] {}: MSI active on vector {:#x}", iface, vector);
                crate::arch::idt::register_nic_irq_vector(vector);
            }

            set_nic_device(dev, irq);
        }
        let _ = handle.start();
    } else {
        log::warn!("E1000: no initialized device");
        handle.fail();
    }
    true
}
