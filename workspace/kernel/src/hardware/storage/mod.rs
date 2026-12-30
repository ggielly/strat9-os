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

//! Storage drivers namespace.

pub mod ahci;
#[cfg(target_arch = "x86_64")]
pub mod ata_legacy;
pub mod nvme;
pub mod virtio_block;
pub mod volmgr;

use crate::hardware::pci_client;

fn probe_ahci() -> Result<(), &'static str> {
    ahci::init();
    Ok(())
}
fn probe_nvme() -> Result<(), &'static str> {
    nvme::init();
    Ok(())
}
fn probe_virtio_block() -> Result<(), &'static str> {
    virtio_block::init();
    Ok(())
}

const STORAGE_CRIT: [pci_client::ProbeCriteria; 1] = [pci_client::ProbeCriteria {
    vendor_id: None,
    device_id: None,
    class_code: Some(pci_client::class::MASS_STORAGE),
    subclass: None,
    prog_if: None,
}];

crate::driver_descriptor!(DRIVER_AHCI, "ahci", crate::hardware::driver::DriverClass::Storage, 10, &STORAGE_CRIT, probe_ahci);
crate::driver_descriptor!(DRIVER_NVME, "nvme", crate::hardware::driver::DriverClass::Storage, 20, &STORAGE_CRIT, probe_nvme);
crate::driver_descriptor!(DRIVER_VIRTIO_BLOCK, "virtio_block", crate::hardware::driver::DriverClass::Storage, 40, &STORAGE_CRIT, probe_virtio_block);

#[cfg(target_arch = "x86_64")]
mod legacy_storage {
    use super::ata_legacy;
    use crate::hardware::pci_client;

    fn probe_ata() -> Result<(), &'static str> {
        ata_legacy::init();
        Ok(())
    }
    const ATA_CRIT: [pci_client::ProbeCriteria; 1] = [pci_client::ProbeCriteria {
        vendor_id: None,
        device_id: None,
        class_code: None,
        subclass: None,
        prog_if: None,
    }];
    crate::driver_descriptor!(DRIVER_ATA_LEGACY, "ata_legacy", crate::hardware::driver::DriverClass::Storage, 30, &ATA_CRIT, probe_ata);
}

/// Performs the init operation.
pub fn init() {
    crate::hardware::driver::run_class(crate::hardware::driver::DriverClass::Storage);
}
