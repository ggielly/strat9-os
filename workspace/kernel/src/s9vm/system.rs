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

//! Chipset system-control ports (`0x92` and `0xCF9`).
//!
//! PC firmware toggles the A20 gate through port `0x92` before it enters
//! protected mode, and resets the machine through the same port or through the
//! PCI reset control register `0xCF9`. A guest that does not see the A20 bit it
//! wrote assumes the gate stayed closed and falls back to the keyboard
//! controller (which the 8042 model does not implement), so the bit must read
//! back.
//!
//! The model is deliberately small: A20 state and reset requests. Reset is
//! recorded and reported to the runner, which turns it into a clean guest
//! abort instead of restarting the world underneath the firmware.

use alloc::vec::Vec;

use super::bootparams::{memory_kind, BootParamsError, MemoryWindow};

/// Decoded CR8 operand of a VMX control-register access exit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cr8Access {
    /// `mov cr8, reg`: bits 11:8 select the source GPR.
    Write { register: u8 },
    /// `mov reg, cr8`: bits 11:8 select the destination GPR.
    Read { register: u8 },
}

/// Decodes a control-register exit qualification when it targets CR8.
///
/// Bits 3:0 identify the control register (`8` is CR8), bit 4 is the access
/// direction (0 = write to CR, 1 = read from CR), and bits 11:8 select the GPR.
pub const fn decode_cr8_access(qualification: u64) -> Option<Cr8Access> {
    if qualification & 0xF != 8 {
        return None;
    }
    let register = ((qualification >> 8) & 0xF) as u8;
    if qualification & (1 << 4) != 0 {
        Some(Cr8Access::Read { register })
    } else {
        Some(Cr8Access::Write { register })
    }
}

/// Extracts the architectural CR8 value (TPR priority nibble, bits 7:4).
pub const fn tpr_to_cr8(tpr: u8) -> u64 {
    ((tpr >> 4) & 0xF) as u64
}

/// Expands a four-bit CR8 value into the local APIC TPR byte (bits 7:4).
pub const fn cr8_to_tpr(cr8: u64) -> u8 {
    ((cr8 & 0xF) as u8) << 4
}

/// Classifies a mapped region before device/ACPI windows are applied.
pub const fn boot_region_kind(memtype: u8) -> u32 {
    if memtype == 0 {
        memory_kind::USABLE
    } else {
        memory_kind::MMIO
    }
}

/// Builds the non-overlapping override windows used by the boot memory map.
///
/// `device_windows` contains `(base, len)` pairs. The ACPI range is the exact
/// encoded image range, not the builder's maximum reservation. Any overlap
/// between two windows is rejected with
/// [`BootParamsError::InvalidMemoryRange`]: the memory-map builder assumes
/// disjoint overrides.
pub fn boot_override_windows(
    device_windows: &[(u64, u64)],
    acpi_range: Option<(u64, u64)>,
) -> Result<Vec<MemoryWindow>, BootParamsError> {
    let mut windows = Vec::with_capacity(device_windows.len() + usize::from(acpi_range.is_some()));
    for &(base, len) in device_windows {
        windows.push(MemoryWindow::new(base, len, memory_kind::MMIO)?);
    }
    if let Some((base, end)) = acpi_range {
        let len = end
            .checked_sub(base)
            .filter(|len| *len != 0)
            .ok_or(BootParamsError::InvalidMemoryRange)?;
        windows.push(MemoryWindow::new(base, len, memory_kind::ACPI_RECLAIMABLE)?);
    }
    for (index, window) in windows.iter().enumerate() {
        if windows[..index]
            .iter()
            .any(|other| window.start < other.end && other.start < window.end)
        {
            return Err(BootParamsError::InvalidMemoryRange);
        }
    }
    Ok(windows)
}

/// System control port A (A20 gate and fast reset).
pub const PORT_A: u16 = 0x92;
/// PCI reset control register.
pub const PORT_RESET: u16 = 0xCF9;

/// `0x92` bit 1: A20 gate enabled.
pub const A20_ENABLE: u8 = 0x02;
/// `0x92` bit 0: fast reset request.
pub const FAST_RESET: u8 = 0x01;

/// True if `port` belongs to the system-control model.
pub const fn handles_port(port: u16) -> bool {
    port == PORT_A || port == PORT_RESET
}

/// State of the system-control ports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SystemControl {
    a20: bool,
    reset: bool,
}

impl SystemControl {
    /// Creates the model with A20 enabled, as firmware leaves it for a boot.
    pub const fn new() -> Self {
        Self {
            a20: true,
            reset: false,
        }
    }

    /// Reads one port.
    pub fn read(&mut self, port: u16) -> Option<u8> {
        match port {
            PORT_A => Some(if self.a20 { A20_ENABLE } else { 0 }),
            PORT_RESET => Some(0),
            _ => None,
        }
    }

    /// Writes one port.
    pub fn write(&mut self, port: u16, value: u8) {
        match port {
            PORT_A => {
                self.a20 = value & A20_ENABLE != 0;
                if value & FAST_RESET != 0 {
                    self.reset = true;
                }
            }
            PORT_RESET => {
                // Bits 1 and 0 both set request a hard reset.
                if value & 0x06 == 0x06 {
                    self.reset = true;
                }
            }
            _ => {}
        }
    }

    /// True if the guest asked for a machine reset.
    pub const fn reset_requested(&self) -> bool {
        self.reset
    }

    /// Takes a pending reset request.
    pub fn take_reset(&mut self) -> bool {
        let pending = self.reset;
        self.reset = false;
        pending
    }

    /// Current A20 state.
    pub const fn a20(&self) -> bool {
        self.a20
    }
}

impl Default for SystemControl {
    fn default() -> Self {
        Self::new()
    }
}
