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

// Simple 64-bit boot stub for QEMU -kernel (Linux boot protocol style)
// For Multiboot-style boot, see boot.S

#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(include_str!("boot64.S"), options(att_syntax));

#[cfg(target_arch = "riscv64")]
core::arch::global_asm!(include_str!("boot64r.S"));

#[cfg(target_arch = "riscv64")]
core::arch::global_asm!(
    include_str!("trap64.S"),
    kernel_rsp_off = const crate::arch::riscv64::percpu::KERNEL_RSP_OFFSET,
    trap_stack_top_off = const crate::arch::riscv64::percpu::TRAP_STACK_TOP_OFFSET,
);

#[cfg(target_arch = "riscv64")]
core::arch::global_asm!(include_str!("switch64.S"));
