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

// USB HID (Human Interface Device) Driver
// Supports boot protocol keyboards and mice
//
// Features:
// - Boot protocol keyboard support
// - Boot protocol mouse support
// - Event queue for key presses and mouse movements
// - PS/2 to USB keycode translation
// - Interrupt transfer polling via xHCI
// - Unification with PS/2: events feed into the same keyboard/mouse buffers
//
// Inspired by Redox usbhid, Asterinas input subsystem, Maestro device manager.

#![allow(dead_code)]

use spin::Mutex;

use crate::{
    arch::{keyboard, mouse},
    sync::SpinLock,
};
use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicBool, Ordering};

pub const HID_BOOT_KEYBOARD: u8 = 0x01;
pub const HID_BOOT_MOUSE: u8 = 0x02;

const KBD_REPORT_SIZE: usize = 8;
const MOUSE_REPORT_SIZE: usize = 4;

#[derive(Clone, Copy, Debug)]
pub struct KeyEvent {
    /// PS/2 set-1 make code (without the 0x80 break bit).
    pub keycode: u8,
    /// Preceded by an 0xE0 prefix (arrows, right Ctrl/Alt, ...).
    pub extended: bool,
    pub pressed: bool,
    pub modifiers: u8,
}

#[derive(Clone, Copy, Debug)]
pub struct MouseEvent {
    pub dx: i8,
    pub dy: i8,
    pub dz: i8,
    pub buttons: u8,
}

pub struct HidKeyboard {
    port: usize,
    slot_id: u8,
    interface: u8,
    endpoint: u8,
    max_packet: u16,
    interval: u8,
    event_queue: Vec<KeyEvent>,
    last_report: [u8; KBD_REPORT_SIZE],
    report_buf: *mut u8,
}

unsafe impl Send for HidKeyboard {}
unsafe impl Sync for HidKeyboard {}

impl HidKeyboard {
    pub fn new(
        port: usize,
        slot_id: u8,
        interface: u8,
        endpoint: u8,
        max_packet: u16,
        interval: u8,
    ) -> Self {
        Self {
            port,
            slot_id,
            interface,
            endpoint,
            max_packet,
            interval,
            event_queue: Vec::with_capacity(64),
            last_report: [0; KBD_REPORT_SIZE],
            report_buf: core::ptr::null_mut(),
        }
    }

    pub fn read_event(&mut self) -> Option<KeyEvent> {
        if self.event_queue.is_empty() {
            None
        } else {
            Some(self.event_queue.remove(0))
        }
    }

    pub fn process_report(&mut self, report: &[u8]) {
        if report.len() < KBD_REPORT_SIZE {
            return;
        }
        let modifiers = report[0];
        let old_modifiers = self.last_report[0];

        // Modifier bits -> set-1 keys (so Shift/Ctrl/AltGr reach the decoder).
        for (mask, key) in strat9_keymap::hid::HID_MODIFIERS {
            let Some((extended, keycode)) = key else {
                continue;
            };
            let (was, is) = (old_modifiers & mask != 0, modifiers & mask != 0);
            if was != is && self.event_queue.len() < 64 {
                self.event_queue.push(KeyEvent {
                    keycode,
                    extended,
                    pressed: is,
                    modifiers,
                });
            }
        }

        for i in 2..8 {
            let usage = report[i];
            if usage == 0 || self.last_report[2..8].contains(&usage) {
                continue;
            }
            if let Some((extended, keycode)) = strat9_keymap::hid::usage_to_set1(usage) {
                if self.event_queue.len() < 64 {
                    self.event_queue.push(KeyEvent {
                        keycode,
                        extended,
                        pressed: true,
                        modifiers,
                    });
                }
            }
        }

        for i in 2..8 {
            let usage = self.last_report[i];
            if usage == 0 || report[2..8].contains(&usage) {
                continue;
            }
            if let Some((extended, keycode)) = strat9_keymap::hid::usage_to_set1(usage) {
                if self.event_queue.len() < 64 {
                    self.event_queue.push(KeyEvent {
                        keycode,
                        extended,
                        pressed: false,
                        modifiers,
                    });
                }
            }
        }

        self.last_report.copy_from_slice(&report[..KBD_REPORT_SIZE]);
    }

    pub fn is_modifier_pressed(&self, modifier: u8) -> bool {
        self.last_report[0] & modifier != 0
    }

    pub fn drain_into_unified(&mut self) {
        for ev in self.event_queue.drain(..) {
            #[cfg(target_arch = "x86_64")]
            keyboard::inject_hid_scancode(ev.keycode, ev.extended, ev.pressed);
            #[cfg(not(target_arch = "x86_64"))]
            if ev.pressed {
                keyboard::inject_hid_scancode(ev.keycode);
            }
        }
    }
}

pub struct HidMouse {
    port: usize,
    slot_id: u8,
    interface: u8,
    endpoint: u8,
    max_packet: u16,
    interval: u8,
    event_queue: Vec<MouseEvent>,
    last_buttons: u8,
    report_buf: *mut u8,
}

unsafe impl Send for HidMouse {}
unsafe impl Sync for HidMouse {}

impl HidMouse {
    pub fn new(
        port: usize,
        slot_id: u8,
        interface: u8,
        endpoint: u8,
        max_packet: u16,
        interval: u8,
    ) -> Self {
        Self {
            port,
            slot_id,
            interface,
            endpoint,
            max_packet,
            interval,
            event_queue: Vec::with_capacity(64),
            last_buttons: 0,
            report_buf: core::ptr::null_mut(),
        }
    }

    pub fn read_event(&mut self) -> Option<MouseEvent> {
        if self.event_queue.is_empty() {
            None
        } else {
            Some(self.event_queue.remove(0))
        }
    }

    pub fn process_report(&mut self, report: &[u8]) {
        if report.len() < 3 {
            return;
        }

        let buttons = report[0];
        let dx = report[1] as i8;
        let dy = report[2] as i8;
        let dz = if report.len() > 3 { report[3] as i8 } else { 0 };

        for i in 0..5 {
            let mask = 1 << i;
            let was_pressed = self.last_buttons & mask != 0;
            let is_pressed = buttons & mask != 0;

            if was_pressed != is_pressed && self.event_queue.len() < 64 {
                self.event_queue.push(MouseEvent {
                    dx: 0,
                    dy: 0,
                    dz: 0,
                    buttons: if is_pressed { mask } else { 0 },
                });
            }
        }

        if (dx != 0 || dy != 0 || dz != 0) && self.event_queue.len() < 64 {
            self.event_queue.push(MouseEvent {
                dx,
                dy,
                dz,
                buttons,
            });
        }

        self.last_buttons = buttons;
    }

    pub fn is_button_pressed(&self, button: u8) -> bool {
        self.last_buttons & (1 << button) != 0
    }

    pub fn drain_into_unified(&mut self) {
        for ev in self.event_queue.drain(..) {
            let left = ev.buttons & 0x01 != 0;
            let right = ev.buttons & 0x02 != 0;
            let middle = ev.buttons & 0x04 != 0;
            #[cfg(target_arch = "x86_64")]
            mouse::push_event_from_hid(ev.dx as i16, ev.dy as i16, ev.dz, left, right, middle);
            #[cfg(not(target_arch = "x86_64"))]
            mouse::push_event_from_hid(ev.dx as i32, ev.dy as i32, ev.buttons);
        }
    }
}

static KEYBOARDS: SpinLock<Vec<Arc<SpinLock<HidKeyboard>>>> = SpinLock::new(Vec::new());
static MICE: SpinLock<Vec<Arc<SpinLock<HidMouse>>>> = SpinLock::new(Vec::new());
static HID_INITIALIZED: AtomicBool = AtomicBool::new(false);

/// Devices found before the host controller was registered, drained in
/// [`init`].
static PENDING_DEVICES: Mutex<Vec<(usize, u8, [u8; 18])>> = Mutex::new(Vec::new());

pub fn init() {
    log::info!("[USB-HID] Initializing HID drivers...");
    HID_INITIALIZED.store(true, Ordering::SeqCst);

    // Devices discovered while a host controller was still initialising are
    // deferred here : at that point the controller was not yet registered,
    // so HID setup could not reach it (and would have locked the wrong one).
    let pending: Vec<(usize, u8, [u8; 18])> = PENDING_DEVICES.lock().drain(..).collect();
    for (port, slot_id, desc) in pending {
        enumerate_device(port, slot_id, &desc);
    }

    log::info!(
        "[USB-HID] Initialized: {} keyboard(s), {} mouse/mice",
        KEYBOARDS.lock().len(),
        MICE.lock().len()
    );
}

/// Defer HID enumeration until all host controllers are registered.
///
/// Called by the xHCI enumeration path, which runs before the controller is
/// published in the global registry.
pub fn queue_device(port: usize, slot_id: u8, dev_desc: &[u8; 18]) {
    PENDING_DEVICES.lock().push((port, slot_id, *dev_desc));
}

pub fn enumerate_device(port: usize, slot_id: u8, dev_desc: &[u8; 18]) {
    let dev_class = dev_desc[4];
    crate::e9_mark!(b'h');
    crate::e9_mark!(dev_class);
    crate::e9_mark!(dev_desc[6]);
    crate::e9_mark!(b'\n');

    if dev_class == 0x03 {
        let protocol = dev_desc[6];
        log::info!(
            "[USB-HID] HID device: port={} slot={} class=03 protocol={:02x}",
            port,
            slot_id,
            protocol
        );

        let Some(controller_arc) = crate::hardware::usb::xhci::get_controller(0) else {
            // xHCI enumeration runs before the controller is published; defer
            // setup until hid::init drains the pending list.
            queue_device(port, slot_id, dev_desc);
            return;
        };
        {
            let mut controller = controller_arc.lock();

            if protocol == 1 {
                controller.set_protocol(slot_id, 0, 0).ok();
            } else if protocol == 2 {
                controller.set_protocol(slot_id, 0, 1).ok();
            }

            let mut config_desc = [0u8; 256];
            if let Ok(mut n) = controller
                .get_configuration_descriptor(slot_id, 0, &mut config_desc, 9)
            {
                if n < 9 || config_desc[0] < 9 || config_desc[1] != 2 {
                    n = 0;
                }
                let total_len =
                    if n >= 9 { u16::from_le_bytes([config_desc[2], config_desc[3]]) as usize } else { 0 };
                if total_len > 9 && total_len <= 256 {
                    if let Ok(got) = controller
                        .get_configuration_descriptor(slot_id, 0, &mut config_desc, total_len)
                    {
                        n = core::cmp::min(got, total_len);
                    }
                }
                let parse_len = core::cmp::min(total_len, core::cmp::min(n, config_desc.len()));

                let mut offset = 9;
                while offset + 9 <= parse_len {
                    let b_length = config_desc[offset];
                    let b_descriptor_type = config_desc[offset + 1];
                    if b_length < 9 || offset + b_length as usize > parse_len {
                        break;
                    }
                    if b_descriptor_type == 4 {
                        let b_interface_class = config_desc[offset + 5];
                        let b_interface_protocol = config_desc[offset + 7];

                        if b_interface_class == 0x03 {
                            let mut ep_offset = offset + 9;
                            while ep_offset + 7 <= offset + b_length as usize {
                                let ep_b_length = config_desc[ep_offset];
                                let ep_b_descriptor_type = config_desc[ep_offset + 1];
                                if ep_b_length < 7 || ep_b_descriptor_type != 5 {
                                    break;
                                }
                                let ep_addr = config_desc[ep_offset + 2];
                                let ep_max_packet = u16::from_le_bytes([
                                    config_desc[ep_offset + 4],
                                    config_desc[ep_offset + 5],
                                ]) & 0x7FF;
                                let ep_interval = config_desc[ep_offset + 6];

                                if (ep_addr & 0x80) != 0
                                    && (ep_addr & 0x0F) != 0
                                    && ep_max_packet != 0
                                    && ep_max_packet <= 1024
                                {
                                    let ep_num = ep_addr & 0x0F;
                                    // xHCI indexes endpoints by DCI, not number.
                                    let dci = (ep_num << 1) | 1;
                                    let ep_type = 7;
                                    crate::e9_mark!(b'K');
                                    crate::e9_mark!(b'b');
                                    crate::e9_mark!(b'0' + b_interface_protocol);
                                    crate::e9_mark!(b'\n');

                                    let setup_ok = controller
                                        .setup_endpoint(
                                            slot_id,
                                            dci,
                                            ep_max_packet as u32,
                                            ep_type,
                                            ep_interval as u32,
                                            0,
                                        )
                                        .is_ok();
                                    crate::e9_mark!(b'K');
                                    crate::e9_mark!(if setup_ok { b's' } else { b'S' });
                                    crate::e9_mark!(b'\n');

                                    let buf_size = ep_max_packet as usize;
                                    let alloc_res = controller
                                        .alloc_interrupt_buffer(slot_id, dci, buf_size);
                                    crate::e9_mark!(b'K');
                                    crate::e9_mark!(if alloc_res.is_ok() { b'a' } else { b'A' });
                                    crate::e9_mark!(b'\n');
                                    if let Ok((_buf_virt, _buf_phys)) = alloc_res {
                                        if b_interface_protocol == 1 {
                                            let mut keyboard = HidKeyboard::new(
                                                port,
                                                slot_id,
                                                config_desc[offset + 2],
                                                ep_addr,
                                                ep_max_packet,
                                                ep_interval,
                                            );
                                            keyboard.report_buf = _buf_virt;
                                            log::info!(
                                                "[USB-HID] Keyboard: port={} slot={} ep={:02x} max_pkt={} interval={}",
                                                port,
                                                slot_id,
                                                ep_addr,
                                                ep_max_packet,
                                                ep_interval
                                            );
                                            KEYBOARDS
                                                .lock()
                                                .push(Arc::new(SpinLock::new(keyboard)));
                                            crate::e9_mark!(b'B');
                                            crate::e9_mark!(b'!');

                                            controller
                                                .submit_interrupt_transfer(slot_id, dci)
                                                .ok();
                                        } else if b_interface_protocol == 2 {
                                            let mut mouse_dev = HidMouse::new(
                                                port,
                                                slot_id,
                                                config_desc[offset + 2],
                                                ep_addr,
                                                ep_max_packet,
                                                ep_interval,
                                            );
                                            mouse_dev.report_buf = _buf_virt;
                                            log::info!(
                                                "[USB-HID] Mouse: port={} slot={} ep={:02x} max_pkt={} interval={}",
                                                port,
                                                slot_id,
                                                ep_addr,
                                                ep_max_packet,
                                                ep_interval
                                            );
                                            MICE.lock().push(Arc::new(SpinLock::new(mouse_dev)));
                                            crate::e9_mark!(b'M');
                                            crate::e9_mark!(b'!');

                                            controller
                                                .submit_interrupt_transfer(slot_id, dci)
                                                .ok();
                                        }
                                    }
                                }
                                ep_offset += ep_b_length as usize;
                            }
                        }
                    }
                    offset += b_length as usize;
                }
            }

            controller.set_configuration(slot_id, 1).ok();
        }
    } else {
        log::info!(
            "[USB-HID] Non-HID device: port={} slot={} class={:02x}",
            port,
            slot_id,
            dev_class
        );
    }
}

/// # Safety
///
/// - `buf` must point to `len` readable bytes of a valid HID report.
pub unsafe fn receive_interrupt_report(slot_id: u8, ep_id: u8, buf: *const u8, len: usize) {
    if buf.is_null() || len == 0 {
        return;
    }

    let report = unsafe { core::slice::from_raw_parts(buf, len) };

    // Runs in IRQ context : never block on a lock a task could hold
    // (poll_all takes the same locks from task context).
    let Some(keyboards) = KEYBOARDS.try_lock() else {
        return;
    };
    for kbd in keyboards.iter() {
        let Some(mut k) = kbd.try_lock() else {
            continue;
        };
        let k_dci = ((k.endpoint & 0x0F) << 1) | ((k.endpoint >> 7) & 0x01);
        if k.slot_id == slot_id && k_dci == ep_id {
            k.process_report(report);
            k.drain_into_unified();
            return;
        }
    }
    drop(keyboards);

    let Some(mut mice) = MICE.try_lock() else {
        return;
    };
    for m in mice.iter_mut() {
        let Some(mut dev) = m.try_lock() else {
            continue;
        };
        let m_dci = ((dev.endpoint & 0x0F) << 1) | ((dev.endpoint >> 7) & 0x01);
        if dev.slot_id == slot_id && m_dci == ep_id {
            dev.process_report(report);
            dev.drain_into_unified();
            return;
        }
    }
}

pub fn get_keyboard(index: usize) -> Option<Arc<SpinLock<HidKeyboard>>> {
    KEYBOARDS.lock().get(index).cloned()
}

pub fn get_mouse(index: usize) -> Option<Arc<SpinLock<HidMouse>>> {
    MICE.lock().get(index).cloned()
}

pub fn keyboard_count() -> usize {
    KEYBOARDS.lock().len()
}

pub fn mouse_count() -> usize {
    MICE.lock().len()
}

pub fn is_available() -> bool {
    HID_INITIALIZED.load(Ordering::Relaxed)
}

pub fn poll_all() {
    for kbd in KEYBOARDS.lock().iter() {
        let mut k = kbd.lock();
        k.drain_into_unified();
    }
    for m in MICE.lock().iter() {
        let mut dev = m.lock();
        dev.drain_into_unified();
    }
}

pub fn notify_transfer_complete(_slot_id: u8, _ep_id: u8) {
    poll_all();
}
