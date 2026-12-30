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

use super::{
    common::{probe_e1000_pci, KernelDma},
    register_device, set_nic_device,
};
use crate::{
    arch::{ioapic, msi},
    hardware::{iommu::Sbdf, pci_client as pci},
    sync::SpinLock,
};
use alloc::sync::Arc;
use e1000::E1000Nic;
use net_core::{NetError, NetworkDevice};

const IGC_IDS: &[u16] = &[
    pci::intel_eth::I225_LM,
    pci::intel_eth::I225_V,
    pci::intel_eth::I226_LM,
    pci::intel_eth::I226_V,
];

pub struct KernelIgc {
    inner: SpinLock<E1000Nic>,
    mac: [u8; 6],
    sbdf: Sbdf,
    dma: KernelDma,
}

impl NetworkDevice for KernelIgc {
    fn name(&self) -> &str {
        "igc"
    }
    fn mac_address(&self) -> [u8; 6] {
        self.mac
    }
    fn link_up(&self) -> bool {
        self.inner.lock().link_up()
    }
    fn receive(&self, buf: &mut [u8]) -> Result<usize, NetError> {
        self.inner.lock().receive(buf)
    }
    fn transmit(&self, buf: &[u8]) -> Result<(), NetError> {
        self.inner.lock().transmit(buf)
    }
    fn handle_interrupt(&self) {
        self.inner.lock().handle_interrupt();
    }
    fn poll(&self) {
        let mut nic = self.inner.lock();
        nic.check_link();
        nic.watchdog_tick(&self.dma);
    }
}

pub fn init() {
    while init_one() {}
}

fn init_one() -> bool {
    let Some(probe) = probe_e1000_pci(IGC_IDS) else {
        return false;
    };

    log::info!(
        "IGC: PCI {:04x}:{:04x} at {:?}",
        probe.pci_dev.vendor_id,
        probe.pci_dev.device_id,
        probe.pci_dev.address
    );

    let handle = match probe.pci_dev.claim("igc") {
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

    let mut init_ok = None;
    for attempt in 0..3 {
        log::info!(
            "IGC: init attempt {} mmio_phys={:#x} mmio_virt={:#x}",
            attempt + 1,
            probe.mmio_phys,
            probe.mmio_virt
        );
        if let Ok(nic) = E1000Nic::init(probe.mmio_virt, &dma) {
            log::info!("IGC: core init ok on attempt {}", attempt + 1);
            init_ok = Some(nic);
            break;
        }
        log::warn!("IGC: core init attempt {} failed", attempt + 1);
        let mut cmd_retry = probe.pci_dev.read_config_u16(pci::config::COMMAND);
        cmd_retry |= pci::command::BUS_MASTER | pci::command::MEMORY_SPACE;
        cmd_retry &= !pci::command::INTERRUPT_DISABLE;
        probe
            .pci_dev
            .write_config_u16(pci::config::COMMAND, cmd_retry);
        core::hint::spin_loop();
    }

    match init_ok {
        Some(nic) => {
            let mac = nic.mac_address();
            let dev = Arc::new(KernelIgc {
                mac,
                inner: SpinLock::new(nic),
                sbdf,
                dma: KernelDma::for_sbdf(sbdf),
            });
            let dev: Arc<dyn NetworkDevice> = dev;
            register_device(dev.clone());
            #[cfg(target_arch = "x86_64")]
            {
                let (irq, vector) = msi::probe_and_enable(&probe.pci_dev, true);
                if irq != 0 && irq != 0xFF {
                    let cmd = probe.pci_dev.read_config_u16(pci::config::COMMAND);
                    handle.claim_irq(irq);
                    if (cmd & pci::command::INTERRUPT_DISABLE) != 0 {
                        handle.claim_msix(1);
                        crate::arch::idt::register_nic_irq_vector(vector);
                    } else {
                        ioapic::route_nic_irq(irq, vector);
                        crate::arch::idt::register_nic_irq(irq);
                    }
                    set_nic_device(dev, irq);
                }
            }
            let _ = handle.start();
        }
        None => {
            log::warn!("IGC: core init failed (likely requires dedicated igc register path)");
            handle.fail();
        }
    }
    true
}
