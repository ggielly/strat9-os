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

//! L2: terminal and exhausted state of the pure 8237 DMA model.

#[path = "../../kernel/src/s9vm/dma.rs"]
mod dma;

use dma::{Dma, FLOPPY_CHANNEL, MASTER_BASE, SLAVE_BASE};

fn program_on(model: &mut Dma, controller: u16, channel: u8, address: u16, count_minus_one: u16) {
    let base = if controller == 0 {
        MASTER_BASE
    } else {
        SLAVE_BASE
    };
    model.write(base + 0x0A, 0x04 | channel);
    model.write(base + 0x0C, 0);
    model.write(base + 2 * u16::from(channel), address as u8);
    model.write(base + 2 * u16::from(channel), (address >> 8) as u8);
    model.write(base + 0x0C, 0);
    model.write(base + 2 * u16::from(channel) + 1, count_minus_one as u8);
    model.write(
        base + 2 * u16::from(channel) + 1,
        (count_minus_one >> 8) as u8,
    );
}

#[test]
fn partial_transfer_keeps_the_channel_active() {
    let mut model = Dma::new();
    program_on(&mut model, 0, 2, 0xF000, 1023);
    model.complete(FLOPPY_CHANNEL, 256);
    let channel = model.channel(FLOPPY_CHANNEL).unwrap();
    assert_eq!(channel.remaining(), 768);
    assert!(!channel.is_exhausted());
    assert_eq!(channel.address, 0xF100);
    assert_eq!(channel.count, 767);
}

#[test]
fn exact_transfer_reaches_zero_and_is_terminal() {
    let mut model = Dma::new();
    program_on(&mut model, 0, 2, 0xFFFF, 511);
    model.complete(FLOPPY_CHANNEL, 512);
    let channel = model.channel(FLOPPY_CHANNEL).unwrap();
    assert_eq!(channel.remaining(), 0);
    assert!(channel.is_exhausted());
    assert_eq!(channel.count, 0);
    assert_eq!(channel.address, 0x01FF);

    model.complete(FLOPPY_CHANNEL, 99);
    assert_eq!(model.channel(FLOPPY_CHANNEL), Some(channel));
}

#[test]
fn overrun_is_clamped_to_the_programmed_capacity() {
    let mut model = Dma::new();
    program_on(&mut model, 0, 2, 0x7C00, 511);
    model.complete(FLOPPY_CHANNEL, 999);
    let channel = model.channel(FLOPPY_CHANNEL).unwrap();
    assert_eq!(channel.remaining(), 0);
    assert!(channel.is_exhausted());
    assert_eq!(channel.address, 0x7E00);
    assert_eq!(channel.count, 0);
}

#[test]
fn address_or_count_programming_resets_terminal_state() {
    let mut model = Dma::new();
    program_on(&mut model, 0, 2, 0x1000, 0);
    model.complete(FLOPPY_CHANNEL, 1);
    assert!(model.channel(2).unwrap().is_exhausted());

    // A new count programs a fresh one-byte transfer without moving the address.
    model.write(0x0C, 0);
    model.write(0x05, 0);
    model.write(0x05, 0);
    let channel = model.channel(2).unwrap();
    assert!(!channel.is_exhausted());
    assert_eq!(channel.remaining(), 1);
    assert_eq!(channel.address, 0x1001);

    model.complete(2, 1);
    model.write(0x0C, 0);
    model.write(0x04, 0x34);
    model.write(0x04, 0x12);
    let channel = model.channel(2).unwrap();
    assert!(!channel.is_exhausted());
    assert_eq!(channel.address, 0x1234);
}

#[test]
fn master_clear_resets_each_channel_independently() {
    let mut model = Dma::new();
    program_on(&mut model, 0, 2, 0x1000, 0);
    program_on(&mut model, 0, 3, 0x2000, 0);
    model.complete(2, 1);
    assert!(!model.channel(3).unwrap().is_exhausted());
    model.complete(3, 1);
    assert!(model.channel(2).unwrap().is_exhausted());
    assert!(model.channel(3).unwrap().is_exhausted());

    model.write(0x0D, 0);
    for index in 0..4 {
        let channel = model.channel(index).unwrap();
        assert!(!channel.is_exhausted());
        assert!(channel.masked);
        assert_eq!(channel.address, 0);
        assert_eq!(channel.count, 0);
    }
}

#[test]
fn slave_registers_share_terminal_semantics_and_have_their_own_clear() {
    let mut model = Dma::new();
    program_on(&mut model, 1, 0, 0x4000, 255);
    model.complete(4, 256);
    assert!(model.channel(4).unwrap().is_exhausted());
    assert_eq!(model.channel(4).unwrap().remaining(), 0);

    model.write(SLAVE_BASE + 0x0D, 0);
    assert!(!model.channel(4).unwrap().is_exhausted());
    assert!(model.channel(4).unwrap().masked);
}
