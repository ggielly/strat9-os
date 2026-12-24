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

//! Shared bounds used when smoltcp hands data across the kernel boundary.
//!
//! Both the shared-memory RX descriptors and the optional bulk ring are
//! produced outside this crate (kernel/NIC and kernel VFS respectively).
//! The silo still validates their geometry before forming slices over
//! device memory, so a corrupted or forged descriptor cannot produce an
//! out-of-bounds read/write.

/// Largest Ethernet frame handed to smoltcp (matches `device::MAX_FRAME_SIZE`).
pub const MAX_FRAME_SIZE: usize = 1514;
/// Upper bound accepted for a kernel-mapped bulk ring (the kernel maps
/// 32 KiB today; leave headroom but keep a hard ceiling).
pub const MAX_BULK_LEN: usize = 1024 * 1024;

/// Validate one shared-queue RX descriptor against the frame pool.
pub fn shared_rx_frame_ok(slot: u32, len: usize, pool_slots: usize) -> bool {
    (slot as usize) < pool_slots && len <= MAX_FRAME_SIZE
}

/// Validate a `OPCODE_BULK_SETUP` region description.
///
/// The kernel maps the ring page-aligned into the server address space;
/// rejecting a zero base, misaligned base or oversized/empty length keeps
/// `bulk_read_tcp`/`bulk_write_tcp` from constructing slices over arbitrary
/// memory if a malformed request ever reaches the silo.
pub fn valid_bulk_region(base: u64, len: usize) -> bool {
    base != 0 && base % 8 == 0 && len != 0 && len <= MAX_BULK_LEN
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_rx_frame_accepts_in_bounds_descriptors() {
        assert!(shared_rx_frame_ok(0, 0, 256));
        assert!(shared_rx_frame_ok(255, MAX_FRAME_SIZE, 256));
    }

    #[test]
    fn shared_rx_frame_rejects_oob_slot_or_length() {
        assert!(!shared_rx_frame_ok(256, 64, 256));
        assert!(!shared_rx_frame_ok(u32::MAX, 64, 256));
        assert!(!shared_rx_frame_ok(1, MAX_FRAME_SIZE + 1, 256));
        assert!(!shared_rx_frame_ok(1, usize::MAX, 256));
    }

    #[test]
    fn bulk_region_validation_rejects_malformed_geometry() {
        assert!(valid_bulk_region(0x1000, 32 * 1024));
        assert!(valid_bulk_region(0x1008, 4096));
        assert!(!valid_bulk_region(0, 4096));
        assert!(!valid_bulk_region(0x1001, 4096));
        assert!(!valid_bulk_region(0x1000, 0));
        assert!(!valid_bulk_region(0x1000, MAX_BULK_LEN + 1));
    }
}
