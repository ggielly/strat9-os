// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2023-26 Guillaume Gielly
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Regression tests for input validation and overflow hardening in bus
//! drivers (user-controllable register paths and hardware-provided metadata).

use strat9_bus_drivers::{
    BusDriver, BusError,
    mips_cdmm::MipsCdmm,
    mvebu_mbus::MvebuMbus,
    qcom_ebi2::Ebi2CsConfig,
    stm32_etzpc::Stm32Etzpc,
    stm32_firewall::FirewallController,
    stm32_rifsc::Stm32Rifsc,
    sun50i_de2::{SramConfig, Sun50iDe2},
    ts_nbus::TsNbus,
};

#[test]
fn ts_nbus_rejects_transactions_without_configured_pins() {
    let mut bus = TsNbus::new();
    assert_eq!(bus.read_reg(0), Err(BusError::InvalidArgument));
    assert_eq!(bus.write_reg(0, 0), Err(BusError::InvalidArgument));
}

#[test]
fn mips_cdmm_rejects_overflowing_device_offset() {
    // Two CDMM devices: type 1 at DRB 0, type 2 at DRB 1.
    let mut regs = vec![0u32; 256 * 64 / 4];
    regs[0] = 1 << 24;
    regs[16] = 2 << 24;
    let base = regs.as_mut_ptr() as usize;
    let mut cdmm = MipsCdmm::new();
    cdmm.init(base).unwrap();
    assert_eq!(
        cdmm.device_read32(1, usize::MAX),
        Err(BusError::InvalidAddress)
    );
    assert_eq!(
        cdmm.device_write32(1, usize::MAX, 0),
        Err(BusError::InvalidAddress)
    );
}

#[test]
fn mvebu_rejects_invalid_window_indices_and_small_sizes() {
    let mut regs = vec![0u32; 0x200 / 4];
    let base = regs.as_mut_ptr() as usize;
    let mut mbus = MvebuMbus::new(usize::MAX, true);
    mbus.init(base).unwrap();

    // Clamped to MAX_WINS (20); out-of-range accesses must be ignored.
    mbus.setup_window(20, 0x1000_0000, 0x10000, 1, 2, None);
    mbus.disable_window(20);
    assert_eq!(mbus.read_window(20).ctrl, 0);

    // Size smaller than 64 KiB must not underflow the size field.
    mbus.setup_window(0, 0x1000_0000, 0x100, 3, 4, Some(0x1234));
    let w = mbus.read_window(0);
    assert_eq!(w.base, 0x1000_0000);
    assert_eq!(w.remap_lo, 0x1234);
    assert_ne!(w.ctrl & 1, 0);
}

#[test]
fn sun50i_de2_validates_sram_config() {
    let mut regs = [0u32; 2];
    let base = regs.as_mut_ptr() as usize;

    let mut de2 = Sun50iDe2::new();
    de2.set_sram_config(SramConfig {
        ctrl_base: base,
        ctrl_offset: 0,
        owner_mask: 0,
        de2_owner: 1,
    });
    assert_eq!(de2.claim_sram(), Err(BusError::InvalidArgument));

    de2.set_sram_config(SramConfig {
        ctrl_base: base + 1,
        ctrl_offset: 0,
        owner_mask: 0xff,
        de2_owner: 1,
    });
    assert_eq!(de2.claim_sram(), Err(BusError::InvalidAddress));
}

#[test]
fn stm32_etzpc_release_validates_firewall_id() {
    let regs = Box::leak(Box::new([0u32; 256]));
    regs[0x3F0 / 4] = (4 << 8) | (2 << 16);
    let mut etzpc = Stm32Etzpc::new();
    etzpc.init(regs.as_mut_ptr() as usize).unwrap();
    assert_eq!(etzpc.release_access(0), Ok(()));
    assert_eq!(etzpc.release_access(6), Err(BusError::InvalidArgument));
}

#[test]
fn stm32_rifsc_rejects_hwcfg_count_outside_register_window() {
    let regs = Box::leak(Box::new([0u32; 0x1000 / 4]));
    regs[0xFEC / 4] = 0xFFFF; // nb_risup = 65535 > register window capacity
    let mut rifsc = Stm32Rifsc::new();
    assert_eq!(
        rifsc.init(regs.as_mut_ptr() as usize),
        Err(BusError::InvalidArgument)
    );
}

#[test]
fn qcom_ebi2_timing_fields_are_masked_to_width() {
    let cfg = Ebi2CsConfig {
        recovery_cycles: 0xFF,
        wr_hold_cycles: 0xFF,
        wr_delta_cycles: 0xFFFF,
        rd_delta_cycles: 0xFFFF,
        wr_wait_cycles: 0xFF,
        rd_wait_cycles: 0x1FF,
        rd_hold_cycles: 0xFFFF,
        adv_oe_recovery: 0xFFFF,
        addr_hold_ena: false,
    };
    assert_eq!(cfg.to_slow_reg(), 0xFFFF_FFFF);
    let trimmed = Ebi2CsConfig {
        recovery_cycles: 0,
        wr_hold_cycles: 0,
        wr_delta_cycles: 0,
        rd_delta_cycles: 0,
        wr_wait_cycles: 0,
        rd_wait_cycles: 0x1FF,
        rd_hold_cycles: 0x1FF,
        adv_oe_recovery: 0x1FF,
        addr_hold_ena: false,
    };
    assert_eq!(trimmed.to_slow_reg(), 0x0F);
    assert_eq!(trimmed.to_fast_reg(), 0xFFFF_0000);
}
