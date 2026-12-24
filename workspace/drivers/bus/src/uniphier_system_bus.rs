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

use crate::{BusChild, BusDriver, BusError, PowerState, mmio::MmioRegion};
use alloc::{string::String, vec::Vec};

const UNIPHIER_SBC_BASE: usize = 0x100;
const UNIPHIER_SBC_CTRL0: usize = 0x200;
const UNIPHIER_SBC_STRIDE: usize = 0x10;
const UNIPHIER_SBC_NR_BANKS: usize = 8;

const UNIPHIER_SBC_BASE_BE: u32 = 1 << 0;
const UNIPHIER_SBC_BASE_DUMMY: u32 = 0xFFFF_FFFF;

const MIN_BANK_SIZE: u32 = 128 * 1024;

const COMPATIBLE: &[&str] = &["socionext,uniphier-system-bus"];

#[derive(Clone, Copy)]
pub struct BankConfig {
    pub base: u32,
    pub end: u32,
}

impl BankConfig {
    /// Performs the empty operation.
    pub const fn empty() -> Self {
        Self { base: 0, end: 0 }
    }

    /// Returns whether valid.
    pub fn is_valid(&self) -> bool {
        self.end > self.base
    }

    /// Performs the size operation.
    pub fn size(&self) -> u32 {
        self.end - self.base
    }
}

pub struct UniphierSystemBus {
    regs: MmioRegion,
    banks: [BankConfig; UNIPHIER_SBC_NR_BANKS],
    boot_swap: bool,
    power_state: PowerState,
    children: Vec<BusChild>,
}

impl UniphierSystemBus {
    /// Creates a new instance.
    pub fn new() -> Self {
        Self {
            regs: MmioRegion::new(),
            banks: [BankConfig::empty(); UNIPHIER_SBC_NR_BANKS],
            boot_swap: false,
            power_state: PowerState::Off,
            children: Vec::new(),
        }
    }

    /// Sets bank.
    pub fn set_bank(&mut self, index: usize, base: u32, end: u32) {
        if index < UNIPHIER_SBC_NR_BANKS {
            let aligned_base = base & !(MIN_BANK_SIZE - 1);
            let aligned_end = (end.saturating_add(MIN_BANK_SIZE - 1)) & !(MIN_BANK_SIZE - 1);
            self.banks[index] = BankConfig {
                base: aligned_base,
                end: aligned_end,
            };
        }
    }

    /// Performs the check boot swap operation.
    pub fn check_boot_swap(&mut self) {
        if !self.regs.is_valid() {
            return;
        }
        let bank0_base = self.regs.read32(UNIPHIER_SBC_BASE);
        self.boot_swap = (bank0_base & UNIPHIER_SBC_BASE_BE) != 0;
        if self.boot_swap {
            self.banks.swap(0, 1);
        }
    }

    /// Performs the apply bank config operation.
    fn apply_bank_config(&self) {
        if !self.regs.is_valid() {
            return;
        }
        for i in 0..UNIPHIER_SBC_NR_BANKS {
            let offset = UNIPHIER_SBC_BASE + i * UNIPHIER_SBC_STRIDE;

            if !self.banks[i].is_valid() {
                let dummy_val = if i < 2 { UNIPHIER_SBC_BASE_DUMMY } else { 0 };
                self.regs.write32(offset, dummy_val);
                continue;
            }

            let bank = &self.banks[i];
            let mask = !(bank.size() - 1);
            let reg_val =
                (bank.base & 0xFFFE_0000) | (((!mask) >> 16) & 0xFFFE) | UNIPHIER_SBC_BASE_BE;

            self.regs.write32(offset, reg_val);
        }
    }

    /// Performs the add child operation.
    pub fn add_child(&mut self, child: BusChild) {
        self.children.push(child);
    }
}

impl BusDriver for UniphierSystemBus {
    /// Performs the name operation.
    fn name(&self) -> &str {
        "uniphier-system-bus"
    }

    /// Performs the compatible operation.
    fn compatible(&self) -> &[&str] {
        COMPATIBLE
    }

    /// Performs the init operation.
    fn init(&mut self, base: usize) -> Result<(), BusError> {
        self.regs.init(base, 0x400);
        self.check_boot_swap();
        self.apply_bank_config();
        self.power_state = PowerState::On;
        Ok(())
    }

    /// Performs the shutdown operation.
    fn shutdown(&mut self) -> Result<(), BusError> {
        self.power_state = PowerState::Off;
        Ok(())
    }

    /// Performs the resume operation.
    fn resume(&mut self) -> Result<(), BusError> {
        self.apply_bank_config();
        self.power_state = PowerState::On;
        Ok(())
    }

    /// Reads reg.
    fn read_reg(&self, offset: usize) -> Result<u32, BusError> {
        if !self.regs.is_valid() {
            return Err(BusError::InitFailed);
        }
        self.regs.check_user_offset(offset)?;
        Ok(self.regs.read32(offset))
    }

    /// Writes reg.
    fn write_reg(&mut self, offset: usize, value: u32) -> Result<(), BusError> {
        if !self.regs.is_valid() {
            return Err(BusError::InitFailed);
        }
        self.regs.check_user_offset(offset)?;
        self.regs.write32(offset, value);
        Ok(())
    }

    /// Performs the children operation.
    fn children(&self) -> Vec<BusChild> {
        self.children.clone()
    }
}
