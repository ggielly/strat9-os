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
    /// Absolute (x, y) for tablets, in HID logical units (0..=0x7fff).
    pub abs: Option<(u16, u16)>,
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
    tablet: bool,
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
        tablet: bool,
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
            tablet,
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
        if self.tablet {
            if report.len() < 6 {
                return;
            }
            let buttons = report[0];
            let x = u16::from_le_bytes([report[1], report[2]]);
            let y = u16::from_le_bytes([report[3], report[4]]);
            {
                use core::sync::atomic::{AtomicU32, Ordering};
                static P: AtomicU32 = AtomicU32::new(0);
                let p = P.fetch_add(1, Ordering::Relaxed);
                if p < 12 {
                    log::info!("[USB-HID] tablet report x={} y={} buttons={:#x}", x, y, buttons);
                }
            }
            if x != 0x7fff || y != 0x7fff || buttons == self.last_buttons {
                // QEMU returns the last position when idle; keep only changes.
            }
            self.event_queue.push(MouseEvent {
                dx: 0,
                dy: 0,
                dz: report[5] as i8,
                buttons,
                abs: Some((x, y)),
            });
            self.last_buttons = buttons;
            if self.event_queue.len() > 32 {
                let drop = self.event_queue.len() - 32;
                self.event_queue.drain(0..drop);
            }
            return;
        }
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
                    abs: None,
                });
            }
        }

        if (dx != 0 || dy != 0 || dz != 0) && self.event_queue.len() < 64 {
            self.event_queue.push(MouseEvent {
                dx,
                dy,
                dz,
                buttons,
                abs: None,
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
            if let Some((x, y)) = ev.abs {
                #[cfg(target_arch = "x86_64")]
                mouse::push_absolute_from_hid(x, y, left, right, middle);
                #[cfg(not(target_arch = "x86_64"))]
                let _ = (x, y, left, right, middle);
                continue;
            }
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

struct HidIface {
    iface_num: u8,
    protocol: u8,
    ep_addr: u8,
    ep_max_packet: u16,
    ep_interval: u8,
}

pub fn enumerate_device(port: usize, slot_id: u8, dev_desc: &[u8; 18]) {
    let Some(controller_arc) = crate::hardware::usb::xhci::get_controller(0) else {
        // xHCI enumeration runs before the controller is published; defer
        // setup until hid::init drains the pending list.
        queue_device(port, slot_id, dev_desc);
        return;
    };

    let mut config_desc = [0u8; 256];
    let mut ifaces: Vec<HidIface> = Vec::new();

    {
        let mut controller = controller_arc.lock();

        // Full configuration descriptor (header first to learn wTotalLength).
        let mut parse_len = 0usize;
        if let Ok(n) = controller.get_configuration_descriptor(slot_id, 0, &mut config_desc, 9) {
            if n >= 9 && config_desc[0] >= 9 && config_desc[1] == 2 {
                let total = u16::from_le_bytes([config_desc[2], config_desc[3]]) as usize;
                parse_len = total.min(config_desc.len());
                if total > 9 && total <= config_desc.len() {
                    let _ = controller
                        .get_configuration_descriptor(slot_id, 0, &mut config_desc, total);
                } else {
                    parse_len = 9;
                }
            }
        }

        // Walk descriptors: interface (4) -> interrupt IN endpoint (5, type 3).
        let mut offset = 9usize;
        while offset + 2 <= parse_len {
            let b_length = config_desc[offset] as usize;
            let b_type = config_desc[offset + 1];
            if b_length < 2 || offset + b_length > parse_len {
                break;
            }
            if b_type == 4 && b_length >= 9 {
                let iface_num = config_desc[offset + 2];
                let if_class = config_desc[offset + 5];
                let if_protocol = config_desc[offset + 7];
                if if_class == 0x03 {
                    let mut ep_offset = offset + b_length;
                    while ep_offset + 2 <= parse_len {
                        let l = config_desc[ep_offset] as usize;
                        let t = config_desc[ep_offset + 1];
                        if l < 2 || ep_offset + l > parse_len || t == 4 {
                            break;
                        }
                        if t == 5 && l >= 7 {
                            let addr = config_desc[ep_offset + 2];
                            let attr = config_desc[ep_offset + 3] & 0x03;
                            let max_packet = u16::from_le_bytes([
                                config_desc[ep_offset + 4],
                                config_desc[ep_offset + 5],
                            ]) & 0x7FF;
                            if attr == 3 && (addr & 0x80) != 0 && max_packet != 0 {
                                ifaces.push(HidIface {
                                    iface_num,
                                    protocol: if_protocol,
                                    ep_addr: addr,
                                    ep_max_packet: max_packet,
                                    ep_interval: config_desc[ep_offset + 6],
                                });
                                break;
                            }
                        }
                        ep_offset += l;
                    }
                }
            }
            offset += b_length;
        }

        if ifaces.is_empty() {
            log::info!(
                "[USB-HID] Non-HID device: port={} slot={} class={:02x}",
                port,
                slot_id,
                dev_desc[4]
            );
            return;
        }

        controller.set_configuration(slot_id, 1).ok();

        for iface in ifaces {
            // Boot protocol only exists for keyboards (1) and mice (2); the
            // QEMU tablet (0) reports absolute coordinates in report protocol.
            let is_tablet = iface.protocol != 1 && iface.protocol != 2;
            if !is_tablet {
                controller.set_protocol(slot_id, iface.iface_num, 0).ok();
            }

            let ep_num = iface.ep_addr & 0x0F;
            let dci = (ep_num << 1) | 1;
            if controller
                .setup_endpoint(
                    slot_id,
                    dci,
                    iface.ep_max_packet as u32,
                    7,
                    iface.ep_interval as u32,
                    0,
                )
                .is_err()
            {
                log::warn!(
                    "[USB-HID] setup_endpoint failed: slot={} dci={}",
                    slot_id,
                    dci
                );
                continue;
            }
            let Ok((buf_virt, _buf_phys)) =
                controller.alloc_interrupt_buffer(slot_id, dci, iface.ep_max_packet as usize)
            else {
                log::warn!("[USB-HID] buffer alloc failed: slot={} dci={}", slot_id, dci);
                continue;
            };

            if iface.protocol == 1 {
                let mut keyboard = HidKeyboard::new(
                    port,
                    slot_id,
                    iface.iface_num,
                    iface.ep_addr,
                    iface.ep_max_packet,
                    iface.ep_interval,
                );
                keyboard.report_buf = buf_virt;
                log::info!(
                    "[USB-HID] Keyboard: port={} slot={} ep={:02x} max_pkt={} interval={}",
                    port,
                    slot_id,
                    iface.ep_addr,
                    iface.ep_max_packet,
                    iface.ep_interval
                );
                KEYBOARDS.lock().push(Arc::new(SpinLock::new(keyboard)));
            } else {
                let mut mouse_dev = HidMouse::new(
                    port,
                    slot_id,
                    iface.iface_num,
                    iface.ep_addr,
                    iface.ep_max_packet,
                    iface.ep_interval,
                    is_tablet,
                );
                mouse_dev.report_buf = buf_virt;
                log::info!(
                    "[USB-HID] {}: port={} slot={} ep={:02x} max_pkt={} interval={}",
                    if is_tablet { "Tablet" } else { "Mouse" },
                    port,
                    slot_id,
                    iface.ep_addr,
                    iface.ep_max_packet,
                    iface.ep_interval
                );
                MICE.lock().push(Arc::new(SpinLock::new(mouse_dev)));
            }
            controller.submit_interrupt_transfer(slot_id, dci).ok();
        }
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
