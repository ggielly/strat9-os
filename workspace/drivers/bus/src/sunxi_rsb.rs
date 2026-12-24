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

const RSB_CTRL: usize = 0x00;
const RSB_CCR: usize = 0x04;
const RSB_INTE: usize = 0x08;
const RSB_INTS: usize = 0x0C;
const RSB_ADDR: usize = 0x10;
const RSB_DATA: usize = 0x1C;
const RSB_LCR: usize = 0x24;
const RSB_DMCR: usize = 0x28;
const RSB_CMD: usize = 0x2C;
const RSB_DAR: usize = 0x30;

const RSB_CTRL_START_TRANS: u32 = 1 << 7;
const RSB_CTRL_ABORT_TRANS: u32 = 1 << 6;
const RSB_CTRL_GLOBAL_INT_ENB: u32 = 1 << 1;
const RSB_CTRL_SOFT_RST: u32 = 1 << 0;

const RSB_INTS_TRANS_ERR_ACK: u32 = 1 << 16;
const RSB_INTS_TRANS_ERR_DATA_MASK: u32 = 0xF << 8;
const RSB_INTS_LOAD_BSY: u32 = 1 << 2;
const RSB_INTS_TRANS_ERR: u32 = 1 << 1;
const RSB_INTS_TRANS_OVER: u32 = 1 << 0;

const RSB_DMCR_DEVICE_START: u32 = 1 << 31;
const RSB_DMCR_MODE_DATA: u32 = 0x7C << 16;
const RSB_DMCR_MODE_REG: u32 = 0x3E << 8;

const RSB_CMD_RD8: u32 = 0x8B;
const RSB_CMD_RD16: u32 = 0x9C;
const RSB_CMD_RD32: u32 = 0xA6;
const RSB_CMD_WR8: u32 = 0x4E;
const RSB_CMD_WR16: u32 = 0x59;
const RSB_CMD_WR32: u32 = 0x63;
const RSB_CMD_STRA: u32 = 0xE8;

const MAX_POLL: u32 = 10000;

const COMPATIBLE: &[&str] = &["allwinner,sun8i-a23-rsb"];

/// Performs the ccr sda out delay operation.
fn ccr_sda_out_delay(v: u32) -> u32 {
    (v & 0x7) << 8
}
/// Performs the ccr clk div operation.
fn ccr_clk_div(v: u32) -> u32 {
    v & 0xFF
}
/// Performs the dar rta operation.
fn dar_rta(v: u32) -> u32 {
    (v & 0xFF) << 16
}
/// Performs the dar da operation.
fn dar_da(v: u32) -> u32 {
    v & 0xFFFF
}

pub struct RsbAddrMap {
    pub hwaddr: u16,
    pub rtaddr: u8,
}

pub const DEFAULT_ADDR_MAP: &[RsbAddrMap] = &[
    RsbAddrMap {
        hwaddr: 0x3A3,
        rtaddr: 0x2D,
    },
    RsbAddrMap {
        hwaddr: 0x745,
        rtaddr: 0x3A,
    },
    RsbAddrMap {
        hwaddr: 0xE89,
        rtaddr: 0x4E,
    },
];

pub struct SunxiRsb {
    regs: MmioRegion,
    clock_freq: u32,
    power_state: PowerState,
    children: Vec<BusChild>,
}

impl SunxiRsb {
    /// Creates a new instance.
    pub fn new() -> Self {
        Self {
            regs: MmioRegion::new(),
            clock_freq: 3_000_000,
            power_state: PowerState::Off,
            children: Vec::new(),
        }
    }

    /// Sets clock freq.
    pub fn set_clock_freq(&mut self, freq: u32) {
        self.clock_freq = freq;
    }

    /// Performs the soft reset operation.
    fn soft_reset(&self) {
        if !self.regs.is_valid() {
            return;
        }
        self.regs.write32(RSB_CTRL, RSB_CTRL_SOFT_RST);
        for _ in 0..MAX_POLL {
            if self.regs.read32(RSB_CTRL) & RSB_CTRL_SOFT_RST == 0 {
                return;
            }
        }
    }

    /// Performs the wait transfer complete operation.
    fn wait_transfer_complete(&self) -> Result<u32, BusError> {
        for _ in 0..MAX_POLL {
            let status = self.regs.read32(RSB_INTS);
            if status & RSB_INTS_LOAD_BSY != 0 {
                self.regs.write32(RSB_INTS, status);
                return Err(BusError::Timeout);
            }
            if status & RSB_INTS_TRANS_ERR != 0 {
                self.regs.write32(RSB_INTS, status);
                return Err(BusError::ProtocolError);
            }
            if status & RSB_INTS_TRANS_OVER != 0 {
                self.regs.write32(RSB_INTS, status);
                return Ok(status);
            }
        }
        Err(BusError::Timeout)
    }

    /// Starts transfer.
    fn start_transfer(&self) {
        self.regs
            .write32(RSB_CTRL, RSB_CTRL_START_TRANS | RSB_CTRL_GLOBAL_INT_ENB);
    }

    /// Sets runtime address.
    pub fn set_runtime_address(&self, hwaddr: u16, rtaddr: u8) -> Result<(), BusError> {
        if !self.regs.is_valid() {
            return Err(BusError::InitFailed);
        }
        self.regs.write32(RSB_CMD, RSB_CMD_STRA);
        self.regs
            .write32(RSB_DAR, dar_rta(rtaddr as u32) | dar_da(hwaddr as u32));
        self.start_transfer();
        self.wait_transfer_complete()?;
        Ok(())
    }

    /// Initializes device mode.
    pub fn init_device_mode(&self) -> Result<(), BusError> {
        if !self.regs.is_valid() {
            return Err(BusError::InitFailed);
        }
        self.regs.write32(
            RSB_DMCR,
            RSB_DMCR_DEVICE_START | RSB_DMCR_MODE_DATA | RSB_DMCR_MODE_REG,
        );
        for _ in 0..MAX_POLL {
            if self.regs.read32(RSB_DMCR) & RSB_DMCR_DEVICE_START == 0 {
                return Ok(());
            }
        }
        Err(BusError::Timeout)
    }

    /// Performs the read8 operation.
    pub fn read8(&self, rtaddr: u8, reg: u8) -> Result<u8, BusError> {
        if !self.regs.is_valid() {
            return Err(BusError::InitFailed);
        }
        self.regs.write32(RSB_CMD, RSB_CMD_RD8);
        self.regs.write32(RSB_DAR, dar_rta(rtaddr as u32));
        self.regs.write32(RSB_ADDR, reg as u32);
        self.start_transfer();
        self.wait_transfer_complete()?;
        Ok(self.regs.read32(RSB_DATA) as u8)
    }

    /// Performs the write8 operation.
    pub fn write8(&self, rtaddr: u8, reg: u8, val: u8) -> Result<(), BusError> {
        if !self.regs.is_valid() {
            return Err(BusError::InitFailed);
        }
        self.regs.write32(RSB_CMD, RSB_CMD_WR8);
        self.regs.write32(RSB_DAR, dar_rta(rtaddr as u32));
        self.regs.write32(RSB_ADDR, reg as u32);
        self.regs.write32(RSB_DATA, val as u32);
        self.start_transfer();
        self.wait_transfer_complete()?;
        Ok(())
    }

    /// Performs the read16 operation.
    pub fn read16(&self, rtaddr: u8, reg: u8) -> Result<u16, BusError> {
        if !self.regs.is_valid() {
            return Err(BusError::InitFailed);
        }
        self.regs.write32(RSB_CMD, RSB_CMD_RD16);
        self.regs.write32(RSB_DAR, dar_rta(rtaddr as u32));
        self.regs.write32(RSB_ADDR, reg as u32);
        self.start_transfer();
        self.wait_transfer_complete()?;
        Ok(self.regs.read32(RSB_DATA) as u16)
    }

    /// Performs the write16 operation.
    pub fn write16(&self, rtaddr: u8, reg: u8, val: u16) -> Result<(), BusError> {
        if !self.regs.is_valid() {
            return Err(BusError::InitFailed);
        }
        self.regs.write32(RSB_CMD, RSB_CMD_WR16);
        self.regs.write32(RSB_DAR, dar_rta(rtaddr as u32));
        self.regs.write32(RSB_ADDR, reg as u32);
        self.regs.write32(RSB_DATA, val as u32);
        self.start_transfer();
        self.wait_transfer_complete()?;
        Ok(())
    }

    /// Performs the add child operation.
    pub fn add_child(&mut self, child: BusChild) {
        self.children.push(child);
    }
}

impl BusDriver for SunxiRsb {
    /// Performs the name operation.
    fn name(&self) -> &str {
        "sunxi-rsb"
    }

    /// Performs the compatible operation.
    fn compatible(&self) -> &[&str] {
        COMPATIBLE
    }

    /// Performs the init operation.
    fn init(&mut self, base: usize) -> Result<(), BusError> {
        self.regs.init(base, 0x40);
        if !self.regs.is_valid() {
            return Err(BusError::InitFailed);
        }
        self.soft_reset();
        self.regs
            .write32(RSB_CCR, ccr_sda_out_delay(1) | ccr_clk_div(3));
        self.init_device_mode()?;
        self.power_state = PowerState::On;
        Ok(())
    }

    /// Performs the shutdown operation.
    fn shutdown(&mut self) -> Result<(), BusError> {
        self.soft_reset();
        self.power_state = PowerState::Off;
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
