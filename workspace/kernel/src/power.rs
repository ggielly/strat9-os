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

//! Platform power control (`SYS_REBOOT`).
//!
//! Arch-neutral entry point. Rebooting tries the ACPI FADT reset register,
//! then the x86 reset-control port, then the keyboard controller. Powering off
//! tries the ACPI PM1a control block, then the QEMU poweroff port. Successful
//! paths never return: they spin on `hlt`.

use crate::{silo::require_silo_admin, syscall::error::SyscallError};

const REBOOT_CMD_REBOOT: u64 = 0;
const REBOOT_CMD_POWEROFF: u64 = 1;

/// ACPI FADT flag: reset register is present and valid.
const FADT_FLAG_RESET_REG: u32 = 1 << 10;
/// ACPI address space id: system I/O.
const ACPI_ADDRESS_SPACE_IO: u8 = 1;
/// ACPI `SLP_EN` bit in the PM1 control register.
const SLP_EN: u16 = 1 << 13;
/// ACPI `SLP_TYP` value for the S5 (soft off) state.
const SLP_TYP_S5: u16 = 5 << 10;

/// `SYS_REBOOT` handler.
pub fn sys_reboot(how: u64) -> Result<u64, SyscallError> {
    require_silo_admin()?;
    // Release persistent display buffers and their module quotas before
    // tearing the platform down.
    crate::hardware::video::framebuffer::shutdown();
    crate::hardware::virtio::gpu::shutdown();
    match how {
        REBOOT_CMD_REBOOT => reboot(),
        REBOOT_CMD_POWEROFF => poweroff(),
        _ => Err(SyscallError::InvalidArgument),
    }
}

#[cfg(target_arch = "x86_64")]
fn halt_forever() -> ! {
    loop {
        // SAFETY: halting with interrupts disabled parks the CPU until the
        // reset/poweroff takes effect (or an NMI arrives).
        unsafe { core::arch::asm!("hlt", options(nomem, nostack)) };
    }
}

/// Bounded busy-wait of roughly `us` microseconds.
///
/// Uses the TSC when calibrated, otherwise a conservative `pause` loop. It can
/// never hang, unlike a PIT poll with no timeout: the reboot path must not
/// depend on any device that may be wedged.
#[cfg(target_arch = "x86_64")]
fn reset_delay_us(us: u64) {
    use crate::arch::x86_64::{boot_timestamp::tsc_khz, rdtsc};

    let khz = tsc_khz();
    if khz == 0 {
        for _ in 0..us.saturating_mul(256) {
            core::hint::spin_loop();
        }
        return;
    }
    let start = rdtsc();
    let budget = khz.saturating_mul(us) / 1000;
    // Hard iteration cap in case the TSC is not monotonic on this platform.
    for _ in 0..20_000_000u32 {
        if rdtsc().wrapping_sub(start) >= budget {
            return;
        }
        core::hint::spin_loop();
    }
}

/// Drain the COM1 transmitter (LSR.TEMT) so the last log lines are not lost.
#[cfg(target_arch = "x86_64")]
fn flush_serial() {
    use crate::arch::x86_64::io::inb;
    const COM1_LSR: u16 = 0x3FD;
    const LSR_TEMT: u8 = 1 << 6;
    for _ in 0..100_000 {
        // SAFETY: COM1 line status register is a read-only status port.
        let lsr = unsafe { inb(COM1_LSR) };
        // 0xFF means no UART is decoded at this address; nothing to drain.
        if lsr == 0xFF || lsr & LSR_TEMT != 0 {
            return;
        }
        core::hint::spin_loop();
    }
}

/// True when CPUID.1:ECX[31] (hypervisor present) is set.
#[cfg(target_arch = "x86_64")]
fn running_under_hypervisor() -> bool {
    core::arch::x86_64::__cpuid(1).ecx & (1 << 31) != 0
}

/// Park every other CPU with an INIT IPI (all-excluding-self shorthand) so
/// none of them keeps running while the platform resets.
#[cfg(target_arch = "x86_64")]
fn park_other_cpus() {
    use crate::arch::x86_64::apic;

    if !apic::is_initialized() {
        return;
    }
    // Fixed destination field is ignored with a shorthand; delivery = INIT,
    // level assert, shorthand = all excluding self.
    apic::send_ipi_raw(0, 0x000C_4500);
}

#[cfg(target_arch = "x86_64")]
fn reboot() -> Result<u64, SyscallError> {
    use crate::arch::x86_64::io::{inb, outb};

    // SAFETY: from here on the machine is being reset; no interrupt handler
    // may run and race with the sequence.
    unsafe { core::arch::asm!("cli", options(nomem, nostack)) };
    park_other_cpus();
    flush_serial();

    if let Some(fadt) = crate::acpi::get_fadt() {
        // Packed struct: copy fields out before taking any reference.
        let flags = fadt.flags;
        let reset_reg = fadt.reset_reg;
        let reset_value = fadt.reset_value;
        if flags & FADT_FLAG_RESET_REG != 0
            && reset_reg.address_space == ACPI_ADDRESS_SPACE_IO
            && reset_reg.phys_addr <= u16::MAX as u64
        {
            // SAFETY: the FADT declared this as a valid system-I/O reset register.
            unsafe {
                outb(reset_reg.phys_addr as u16, reset_value);
            }
            // If the platform ignores it, fall through to the legacy paths
            // instead of hanging forever.
            reset_delay_us(50_000);
        }
    }

    // SAFETY: legacy reset control port (0xCF9): SYS_RST, then hard reset
    // (SYS_RST | RST_CPU), then full reset, each given time to take effect.
    unsafe {
        outb(0xCF9, 0x02);
        reset_delay_us(20);
        outb(0xCF9, 0x06);
        reset_delay_us(50_000);
        outb(0xCF9, 0x0E);
        reset_delay_us(50_000);
    }

    // 8042 pulse, only if a controller answers and accepts commands. Writing
    // to a full input buffer can stall the CPU, so give up if IBF never clears.
    // SAFETY: standard PS/2 controller status/command port.
    unsafe {
        const PS2_CMD: u16 = 0x64;
        const IBF: u8 = 1 << 1;
        if inb(PS2_CMD) != 0xFF {
            let mut ready = false;
            for _ in 0..100_000 {
                if inb(PS2_CMD) & IBF == 0 {
                    ready = true;
                    break;
                }
                core::hint::spin_loop();
            }
            if ready {
                outb(PS2_CMD, 0xFE);
                reset_delay_us(50_000);
            }
        }
    }

    // Last resort: triple fault. An empty IDT makes the breakpoint fault,
    // then the double fault, then the CPU shuts down and the chipset resets.
    // SAFETY: intentionally unrecoverable; we are past every other option.
    unsafe {
        let null_idt: [u8; 10] = [0; 10];
        core::arch::asm!(
            "lidt [{0}]",
            "int3",
            in(reg) null_idt.as_ptr(),
            options(nostack),
        );
    }
    halt_forever()
}

#[cfg(target_arch = "x86_64")]
fn poweroff() -> Result<u64, SyscallError> {
    use crate::arch::x86_64::io::{io_wait, outb, outw};

    // SAFETY: from here on the machine is being powered off.
    unsafe { core::arch::asm!("cli", options(nomem, nostack)) };
    park_other_cpus();
    flush_serial();

    if let Some(fadt) = crate::acpi::get_fadt() {
        let pm1a = fadt.pm1a_control_block;
        let pm1b = fadt.pm1b_control_block;
        if pm1a != 0 && pm1a <= u16::MAX as u32 {
            // SAFETY: PM1 control blocks are fixed ACPI system-I/O registers.
            unsafe {
                outw(pm1a as u16, SLP_TYP_S5 | SLP_EN);
                io_wait();
                if pm1b != 0 && pm1b <= u16::MAX as u32 {
                    outw(pm1b as u16, SLP_TYP_S5 | SLP_EN);
                }
            }
            reset_delay_us(50_000);
        }
    }

    // SAFETY: QEMU (PIIX4 / Q35 ACPI) power-off port, kept unconditional as it
    // always was.
    unsafe {
        outw(0x604, 0x2000);
    }
    reset_delay_us(10_000);

    // The remaining ports are hypervisor conventions. On bare metal they can
    // alias real chipset registers (0x501 sits in the usual ICH GPIO window),
    // so they are only touched when CPUID reports a hypervisor.
    if running_under_hypervisor() {
        // SAFETY: hypervisor-specific ports, on a hypervisor.
        unsafe {
            outw(0xB004, 0x2000); // older QEMU / Bochs
            reset_delay_us(10_000);
            outw(0x4004, 0x3400); // VirtualBox
            reset_delay_us(10_000);
            outb(0x501, 0); // QEMU isa-debug-exit, if enabled
        }
    }
    halt_forever()
}

#[cfg(not(target_arch = "x86_64"))]
fn reboot() -> Result<u64, SyscallError> {
    Err(SyscallError::NotImplemented)
}

#[cfg(not(target_arch = "x86_64"))]
fn poweroff() -> Result<u64, SyscallError> {
    Err(SyscallError::NotImplemented)
}
