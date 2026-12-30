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

//! Hardware integration layer.
//!
//! See also: [Driver Model Guide](https://strat9-os.org/strat9-os-docs/driver-model.html)
//! for component trait, PCI enumeration, and driver categories.

pub mod amdgpu;
pub mod device;
pub mod driver;
pub mod ec;
pub mod iommu;
pub mod module;
pub mod module_loader;
#[cfg(feature = "selftest")]
pub mod kmod_selftest_image;
pub mod nic;
pub mod pci_client;
pub mod storage;
pub mod thermal;
pub mod timer;
pub mod usb;
pub mod video;
pub mod virtio;

/// Early hardware base init: IOMMU discovery, EC, thermal.
///
/// Driver probing is orchestrated by the hardware-stage components
/// (`nic_init`, `storage_init`, `timer_init`, `usb_init`, `gpu_init`) through
/// the declarative driver registry, so this function no longer calls driver
/// probes directly.
pub fn init() {
    // Parse DMAR/IVRS and record the discovery summary.  This never programs
    // translation: `iommu::activate()` stays false until the backend is ready.
    iommu::init();
    #[cfg(feature = "iommu-activate")]
    {
        // Must run before the NIC/storage probes: those drivers create their
        // domains only when `iommu::enabled()` is already true.
        if iommu::activate() {
            crate::serial_println!(
                "[IOMMU] translation active before device probe (pass-through for unmigrated devices)"
            );
        } else {
            crate::serial_println!(
                "[IOMMU] activation requested by feature but failed; DMA stays physical"
            );
        }
    }
    ec::init();
    thermal::init();
}

/// GPU/video init: VirtIO GPU, AMD GPU, framebuffer.
pub fn gpu_init() {
    module::register_builtin("virtio_gpu");
    module::register_builtin("amdgpu");
    module::register_builtin("framebuffer");
    virtio::gpu::init();
    amdgpu::init();
    video::framebuffer::init();
}
