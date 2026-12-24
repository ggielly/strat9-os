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

use core::arch::asm;

/// Legacy SBI v0.1 extension id for `set_timer` (eid 0, fid 0).
const SBI_EXTENSION_LEGACY_TIMER: usize = 0x00;
/// SBI v0.2 TIME extension (`0x54494D45`, "TIME").
const SBI_EXTENSION_TIME: usize = 0x5449_4d45;
const SBI_SET_TIMER: usize = 0x00;

/// Issue an SBI ecall. Returns `(error, value)` from a0/a1.
fn call(extension: usize, function: usize, arg0: usize, arg1: usize) -> (usize, usize) {
    let mut a0 = arg0;
    let mut a1 = arg1;
    unsafe {
        asm!(
            "ecall",
            inlateout("a0") a0,
            inlateout("a1") a1,
            in("a7") extension,
            in("a6") function,
            options(nostack)
        );
    }
    (a0, a1)
}

pub fn set_timer(value: u64) -> Result<(), usize> {
    // Try the modern TIME extension first, then the legacy call. Both
    // report the error code in a0 (a1 is the value payload).
    let (error, _) = call(SBI_EXTENSION_TIME, SBI_SET_TIMER, value as usize, 0);
    if error == 0 {
        return Ok(());
    }
    let (legacy_error, _) = call(SBI_EXTENSION_LEGACY_TIMER, 0, value as usize, 0);
    if legacy_error == 0 {
        Ok(())
    } else {
        Err(error)
    }
}
