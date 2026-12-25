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

// USB UHCI (Universal Host Controller Interface) Driver
// Reference: UHCI spec (USB 1.1)
//
// Features:
// - UHCI controller initialization
// - Port management
// - Frame list and TD/QH management
// - Low-speed USB 1.1 support

#![allow(dead_code)]

use crate::{
    arch::x86_64::io::inw,
    hardware::pci_client::{self as pci, Bar, ProbeCriteria},
    memory::{phys_to_virt, PhysFrame},
    x86_crate_shim::instructions::port::Port,
};
use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicBool, Ordering};
use spin::Mutex;

/// Allocate a zeroed frame whose entire 4 KiB fits in 32-bit DMA space.
fn alloc_low_frame() -> Option<PhysFrame> {
    for _ in 0..8 {
        let frame = crate::memory::allocate_zeroed_frame()?;
        let end = frame.start_address.as_u64().checked_add(4096)?;
        if end <= 1u64 << 32 {
            return Some(frame);
        }
        crate::sync::with_irqs_disabled(|token| {
            crate::memory::free_frame(token, frame);
        });
    }
    None
}

const UHCI_USBCMD: u16 = 0x00;
const UHCI_USBSTS: u16 = 0x02;
const UHCI_USBINTR: u16 = 0x04;
const UHCI_FRNUM: u16 = 0x06;
const UHCI_FRBASEADDR: u16 = 0x08;
const UHCI_SOFMOD: u16 = 0x0C;
const UHCI_PORTSC: u16 = 0x10;

const USBCMD_RUN_STOP: u16 = 1 << 0;
const USBCMD_HCRESET: u16 = 1 << 1;
const USBCMD_EGSM: u16 = 1 << 3;
const USBCMD_FGSM: u16 = 1 << 4;
const USBCMD_CONFIGURE: u16 = 1 << 6;
const USBCMD_MAX_PACKET: u16 = 1 << 7;

const USBSTS_USBINT: u16 = 1 << 0;
const USBSTS_USBERR: u16 = 1 << 1;
const USBSTS_RD: u16 = 1 << 2;
const USBSTS_HSE: u16 = 1 << 3;
const USBSTS_HCPE: u16 = 1 << 4;
const USBSTS_HCH: u16 = 1 << 5;

const PORTSC_CCS: u16 = 1 << 0;
const PORTSC_CSC: u16 = 1 << 1;
const PORTSC_PE: u16 = 1 << 2;
const PORTSC_PEC: u16 = 1 << 3;
const PORTSC_LSDA: u16 = 1 << 8;
const PORTSC_PR: u16 = 1 << 9;

const TD_TOKEN_ACTIVE: u32 = 1 << 23;
const TD_TOKEN_IOC: u32 = 1 << 24;
const TD_TOKEN_LS: u32 = 1 << 26;
const TD_TOKEN_ERRCNT_SHIFT: u32 = 27;
const TD_TOKEN_TOGGLE: u32 = 1 << 19;
const TD_TOKEN_MAXPKT_SHIFT: u32 = 21;
const TD_TOKEN_MAXPKT_MASK: u32 = 0x7FF << 21;
const TD_TOKEN_DEVADDR_SHIFT: u32 = 8;
const TD_TOKEN_ENDPT_SHIFT: u32 = 15;

const TD_LINK_PTR_MASK: u32 = 0xFFFFFFF0;
const TD_LINK_VF: u32 = 1 << 0;
const TD_LINK_QH: u32 = 1 << 1;


/// UHCI encodes the transfer length as `len - 1` in 11 bits, so a zero-byte
/// TD is 0x7ff (0x7ff + 1 wraps to 0).
fn uhci_len_field(len: usize) -> u32 {
    (((len.wrapping_sub(1)) & 0x7FF) as u32) << TD_TOKEN_MAXPKT_SHIFT
}

#[repr(C)]
struct UhciTD {
    link_ptr: u32,
    ctrl_status: u32,
    token: u32,
    buffer: u32,
}

#[repr(C)]
struct UhciQH {
    head_link: u32,
    element_link: u32,
}

pub struct UhciPort {
    port_num: usize,
    enabled: bool,
    connected: bool,
    low_speed: bool,
}

pub struct UhciController {
    io_base: u16,
    usbcmd: Port<u16>,
    usbsts: Port<u16>,
    usbintr: Port<u16>,
    frnum: Port<u16>,
    frbaseaddr: Port<u32>,
    sofmod: Port<u16>,
    max_ports: usize,
    ports: Vec<UhciPort>,
    frame_list: *mut u32,
    frame_list_phys: u64,
}

unsafe impl Send for UhciController {}
unsafe impl Sync for UhciController {}

impl UhciController {
    /// Creates a new instance.
    pub unsafe fn new(pci_dev: pci::PciDevice) -> Result<Arc<Self>, &'static str> {
        let io_base = match pci_dev.read_bar(4) {
            Some(Bar::Io { port }) if port != 0 && (port & 3) == 0 => port,
            _ => return Err("Invalid BAR4"),
        };

        let mut controller = Self {
            io_base,
            usbcmd: Port::new(io_base + UHCI_USBCMD),
            usbsts: Port::new(io_base + UHCI_USBSTS),
            usbintr: Port::new(io_base + UHCI_USBINTR),
            frnum: Port::new(io_base + UHCI_FRNUM),
            frbaseaddr: Port::new(io_base + UHCI_FRBASEADDR),
            sofmod: Port::new(io_base + UHCI_SOFMOD),
            max_ports: 2, // UHCI typically has 2 ports
            ports: Vec::new(),
            frame_list: core::ptr::null_mut(),
            frame_list_phys: 0,
        };

        controller.init()?;
        Ok(Arc::new(controller))
    }

    /// Performs the init operation.
    fn init(&mut self) -> Result<(), &'static str> {
        unsafe {
            let mut cmd = self.usbcmd.read();
            cmd &= !USBCMD_RUN_STOP;
            self.usbcmd.write(cmd);
            let mut timeout = 10000;
            while self.usbsts.read() & USBSTS_HCH == 0 {
                core::hint::spin_loop();
                timeout -= 1;
                if timeout == 0 {
                    return Err("UHCI: controller did not halt");
                }
            }

            cmd = self.usbcmd.read();
            cmd |= USBCMD_HCRESET;
            self.usbcmd.write(cmd);
            let mut reset_ok = false;
            for _ in 0..10000 {
                if self.usbcmd.read() & USBCMD_HCRESET == 0 {
                    reset_ok = true;
                    break;
                }
                core::hint::spin_loop();
            }
            if !reset_ok {
                return Err("UHCI: controller reset timed out");
            }

            // Initialize ports
            for i in 0..self.max_ports {
                let portsc = self.read_portsc(i);
                self.ports.push(UhciPort {
                    port_num: i,
                    enabled: (portsc & PORTSC_PE) != 0,
                    connected: (portsc & PORTSC_CCS) != 0,
                    low_speed: (portsc & PORTSC_LSDA) != 0,
                });
            }

            // Initialize frame list
            self.init_frame_list()?;

            // Enable interrupts
            self.usbintr
                .write(USBSTS_USBINT | USBSTS_USBERR | USBSTS_RD);

            // Start the controller
            cmd = self.usbcmd.read();
            cmd |= USBCMD_RUN_STOP | USBCMD_CONFIGURE | USBCMD_MAX_PACKET;
            self.usbcmd.write(cmd);
        }
        Ok(())
    }

    /// Initializes frame list.
    unsafe fn init_frame_list(&mut self) -> Result<(), &'static str> {
        // Allocate frame list (4KB aligned, 1024 entries for 1ms frames)
        let frame = alloc_low_frame().ok_or("Failed to allocate frame list")?;
        self.frame_list_phys = frame.start_address.as_u64();
        self.frame_list = phys_to_virt(self.frame_list_phys) as *mut u32;
        core::ptr::write_bytes(self.frame_list as *mut u8, 0, 4096);

        // Set up frame list (all entries point to termination)
        for i in 0..1024 {
            *self.frame_list.add(i) = 0x0001; // Terminate bit
        }

        self.frbaseaddr
            .write((self.frame_list_phys & 0xFFFFF000) as u32);

        Ok(())
    }

    /// Reads portsc.
    unsafe fn read_portsc(&self, port: usize) -> u16 {
        let mut port_reg = Port::new(self.io_base + UHCI_PORTSC + (port as u16) * 2);
        port_reg.read()
    }

    /// Writes portsc.
    unsafe fn write_portsc(&self, port: usize, val: u16) {
        let mut port_reg = Port::new(self.io_base + UHCI_PORTSC + (port as u16) * 2);
        port_reg.write(val);
    }

    /// Performs the port count operation.
    pub fn port_count(&self) -> usize {
        self.max_ports
    }

    /// Returns whether port connected.
    pub fn is_port_connected(&self, port: usize) -> bool {
        if port >= self.ports.len() {
            return false;
        }
        self.ports[port].connected
    }

    /// Returns whether low speed.
    pub fn is_low_speed(&self, port: usize) -> bool {
        if port >= self.ports.len() {
            return false;
        }
        self.ports[port].low_speed
    }

    /// Reset a port and wait for enable.
    unsafe fn reset_port(&self, port: usize) -> bool {
        let mut portsc = self.read_portsc(port);
        if portsc & PORTSC_CCS == 0 {
            return false;
        }

        // Port reset: UHCI lets software drive PR; QEMU (and real HCs) require
        // PE to be set by software for a full-speed device. Waiting for the
        // hardware to raise PE never succeeds.
        self.write_portsc(port, portsc | PORTSC_PR);
        for _ in 0..100_000u32 {
            core::hint::spin_loop();
        }
        let after = self.read_portsc(port) & !PORTSC_PR;
        self.write_portsc(port, after | PORTSC_PE);
        for _ in 0..100_000u32 {
            core::hint::spin_loop();
        }

        // Wait for port enable
        for _ in 0..20_000_000u32 {
            portsc = self.read_portsc(port);
            if portsc & PORTSC_PE != 0 {
                return true;
            }
            if portsc & PORTSC_CCS == 0 {
                return false;
            }
            core::hint::spin_loop();
        }
        false
    }

    /// Execute a USB control transfer via a frame list slot.
    ///
    /// Temporarily replaces a frame list entry with our QH, waits for
    /// completion, then restores the original entry.
    unsafe fn ctrl_transfer(
        &self,
        _port: usize,
        setup_data: &[u8; 8],
        data_buf: Option<&mut [u8]>,
        data_len: usize,
        device_addr: u8,
        _max_packet: u32,
        low_speed: bool,
    ) -> Result<usize, &'static str> {
        if data_len > 4096 {
            return Err("UHCI: control transfer too large");
        }
        if let Some(buf) = &data_buf {
            if buf.len() < data_len {
                return Err("UHCI: control buffer too small");
            }
        }
        // Allocate QH
        let qh_frame = alloc_low_frame().ok_or("UHCI: QH alloc failed")?;
        let qh_phys = qh_frame.start_address.as_u64();
        let qh_virt = phys_to_virt(qh_phys) as *mut UhciQH;

        // Allocate setup TD
        let td_setup_frame = alloc_low_frame().ok_or("UHCI: TD alloc failed")?;
        let td_setup_phys = td_setup_frame.start_address.as_u64();
        let td_setup_virt = phys_to_virt(td_setup_phys) as *mut UhciTD;

        // Allocate setup buffer
        let setup_buf_frame = alloc_low_frame().ok_or("UHCI: setup buf alloc failed")?;
        let setup_buf_phys = setup_buf_frame.start_address.as_u64();
        let setup_buf_virt = phys_to_virt(setup_buf_phys) as *mut u8;
        core::ptr::copy_nonoverlapping(setup_data.as_ptr(), setup_buf_virt, 8);

        let dir_in = (setup_data[0] & 0x80) != 0;
        let has_data = data_buf.is_some();

        // UHCI TD token layout (32-bit, spec §7.1.3):
        //   31:29 = reserved
        //   28:27 = error count
        //   26    = low-speed device
        //   25    = reserved
        //   24    = IOC
        //   23    = Active
        //   22:20 = reserved
        //   19    = Data Toggle
        //   18:16 = total bytes (bits 10:0 of count, max 0x7FF=2047)
        //   15    = reserved
        //   14:9  = device address
        //   8:6   = endpoint
        //   5:0   = PID code

        // ctrl_status field: Active + Error Count + Low Speed
        let ctrl_base = TD_TOKEN_ACTIVE
            | (3u32 << TD_TOKEN_ERRCNT_SHIFT)
            | (if low_speed { TD_TOKEN_LS } else { 0 });

        // token field: IOC + Data Toggle + Bytes + DevAddr + EndPt + PID
        // Setup TD: PID=0x2D (SETUP), 8 bytes, DATA0 (toggle=0)
        let setup_token = uhci_len_field(8)
            | ((device_addr as u32 & 0x7F) << TD_TOKEN_DEVADDR_SHIFT)
            | (0u32 << TD_TOKEN_ENDPT_SHIFT)
            | 0x2Du32; // PID = SETUP
        (*td_setup_virt).link_ptr = TD_LINK_VF; // terminate (fixed below when chained)
        (*td_setup_virt).ctrl_status = ctrl_base;
        (*td_setup_virt).token = setup_token;
        (*td_setup_virt).buffer = setup_buf_phys as u32;

        // Allocate status TD (always needed)
        let td_status_frame = alloc_low_frame().ok_or("UHCI: status TD alloc failed")?;
        let td_status_phys = td_status_frame.start_address.as_u64();
        let td_status_virt = phys_to_virt(td_status_phys) as *mut UhciTD;

        let mut data_dma_phys: u64 = 0;
        if has_data && data_len > 0 {
            // Allocate data buffer
            let data_buf_frame = alloc_low_frame().ok_or("UHCI: data buf alloc failed")?;
            let data_buf_phys_addr = data_buf_frame.start_address.as_u64();
            data_dma_phys = data_buf_phys_addr;
            let data_buf_virt_addr = phys_to_virt(data_buf_phys_addr) as *mut u8;

            if !dir_in {
                if let Some(ref buf) = data_buf {
                    core::ptr::copy_nonoverlapping(buf.as_ptr(), data_buf_virt_addr, data_len);
                }
            }

            // Data TD: toggle=1 (DATA1), PID IN/OUT
            let td_data_frame = alloc_low_frame().ok_or("UHCI: data TD alloc failed")?;
            let td_data_phys = td_data_frame.start_address.as_u64();
            let td_data_virt = phys_to_virt(td_data_phys) as *mut UhciTD;

            let data_pid: u32 = if dir_in { 0x69 } else { 0xE1 };
            let data_token = TD_TOKEN_TOGGLE
                | uhci_len_field(data_len)
                | ((device_addr as u32 & 0x7F) << TD_TOKEN_DEVADDR_SHIFT)
                | (0u32 << TD_TOKEN_ENDPT_SHIFT)
                | data_pid;
            (*td_data_virt).link_ptr = TD_LINK_VF;
            (*td_data_virt).ctrl_status = ctrl_base;
            (*td_data_virt).token = data_token;
            (*td_data_virt).buffer = data_buf_phys_addr as u32;

            // Status TD: toggle=0, 0 bytes, IOC=1, PID opposite direction
            let status_pid: u32 = if dir_in { 0xE1 } else { 0x69 };
            let status_token = TD_TOKEN_IOC
                | TD_TOKEN_TOGGLE
                | uhci_len_field(0)
                | ((device_addr as u32 & 0x7F) << TD_TOKEN_DEVADDR_SHIFT)
                | (0u32 << TD_TOKEN_ENDPT_SHIFT)
                | status_pid;
            (*td_status_virt).link_ptr = TD_LINK_VF; // end of chain
            (*td_status_virt).ctrl_status = ctrl_base;
            (*td_status_virt).token = status_token;
            (*td_status_virt).buffer = 0;

            // Chain TDs
            (*td_setup_virt).link_ptr = td_data_phys as u32;
            (*td_data_virt).link_ptr = td_status_phys as u32;
        } else {
            // Status-only TD: toggle=1, 0 bytes, IOC=1
            let status_token = TD_TOKEN_IOC
                | TD_TOKEN_TOGGLE
                | uhci_len_field(0)
                | ((device_addr as u32 & 0x7F) << TD_TOKEN_DEVADDR_SHIFT)
                | (0u32 << TD_TOKEN_ENDPT_SHIFT)
                | 0x69u32; // PID = IN
            (*td_status_virt).link_ptr = TD_LINK_VF; // end of chain
            (*td_status_virt).ctrl_status = ctrl_base;
            (*td_status_virt).token = status_token;
            (*td_status_virt).buffer = 0;

            (*td_setup_virt).link_ptr = td_status_phys as u32;
        }

        // Set up QH
        // UHCI link word: bit0 = terminate, bit1 = QH, bit2 = depth-first.
        (*qh_virt).head_link = 0x0000_0001; // terminate
        (*qh_virt).element_link = (td_setup_phys as u32) | 0x4; // depth-first TD chain

        // Compute status TD physical address for completion polling
        // The TDs live in separately allocated frames : never derive their
        // address from td_setup_phys + offset.
        let status_td_phys = td_status_phys;

        // Point *every* frame at the QH: writing only the current frame index
        // races with the controller (it may already have passed it, leaving a
        // full 1 s loop before the transfer runs).
        for i in 0..1024 {
            core::ptr::write_volatile(
                self.frame_list.add(i),
                (qh_phys as u32 & 0xFFFFFFF0) | TD_LINK_QH,
            );
        }
        // Wait for completion: poll the status TD (it carries IOC and is ran
        // after the data stage). 2 MiB of frame list must not be touched again
        // until the controller leaves this QH.
        let status_td_virt = phys_to_virt(status_td_phys) as *const UhciTD;
        let mut transferred = 0;
        let mut completed = false;
        for _ in 0..50_000_000u32 {
            // ACTIVE lives in the control/status word, not in the token.
            let ctrl = core::ptr::read_volatile(core::ptr::addr_of!((*status_td_virt).ctrl_status));
            if ctrl & TD_TOKEN_ACTIVE == 0 {
                let actual = ((ctrl & 0x7FF) as usize) + 1;
                if dir_in && has_data && data_len > 0 {
                    if let Some(buf) = data_buf {
                        let n = actual.min(data_len);
                        let data_buf_ptr = phys_to_virt(data_dma_phys) as *const u8;
                        core::ptr::copy_nonoverlapping(data_buf_ptr, buf.as_mut_ptr(), n);
                        transferred = n;
                    }
                }
                completed = true;
                break;
            }
            core::hint::spin_loop();
        }
        // Terminate every frame again (the frame list is only used for
        // synchronous control transfers).
        for i in 0..1024 {
            core::ptr::write_volatile(self.frame_list.add(i), 0x0000_0001);
        }
        if !completed {
            let sc = core::ptr::read_volatile(core::ptr::addr_of!((*td_setup_virt).ctrl_status));
            let stc = core::ptr::read_volatile(core::ptr::addr_of!((*status_td_virt).ctrl_status));
            log::warn!(
                "[UHCI] ctrl timeout req={:02x}/{:02x} setup_ctrl={:08x} status_ctrl={:08x}",
                setup_data[0], setup_data[1], sc, stc
            );
            return Err("UHCI: control transfer timeout");
        }
        Ok(transferred)
    }

    /// Enumerate connected ports and hand off HID devices.
    fn enumerate_all_ports(&self) {
        crate::e9_mark!(b'W');
        let mut usb_address: u8 = 1;

        for port in 0..self.max_ports {
            let portsc = unsafe { self.read_portsc(port) };
            if portsc & PORTSC_CCS == 0 {
                continue;
            }

            log::info!("[UHCI] Port {} connected, resetting...", port);

            if !unsafe { self.reset_port(port) } {
                log::warn!("[UHCI] Port {} reset failed", port);
                continue;
            }

            let low_speed = self.is_low_speed(port);
            let max_packet: u32 = if low_speed { 8 } else { 64 };
            log::info!(
                "[UHCI] Port {} low_speed={} max_pkt={}",
                port,
                low_speed,
                max_packet
            );

            // Set address
            let addr = usb_address;
            let ctrl_dev_addr = [0x00u8, 0x05, addr, 0x00, 0x00, 0x00, 0x00, 0x00];
            if unsafe {
                self.ctrl_transfer(port, &ctrl_dev_addr, None, 0, 0, max_packet, low_speed)
            }
            .is_err()
            {
                log::warn!("[UHCI] Port {} set address failed", port);
                continue;
            }

            // Get descriptor (8 bytes) to learn max_packet0
            let get_desc_8 = [0x80u8, 0x06, 0x00, 0x01, 0x00, 0x00, 8, 0x00];
            let mut desc8 = [0u8; 8];
            if unsafe {
                self.ctrl_transfer(
                    port,
                    &get_desc_8,
                    Some(&mut desc8),
                    8,
                    addr,
                    max_packet,
                    low_speed,
                )
            }
            .is_err()
            {
                log::warn!("[UHCI] Port {} get desc (8) failed", addr);
                usb_address += 1;
                continue;
            }

            log::info!(
                "[UHCI] desc8 = {:02x} {:02x} {:02x} {:02x} {:02x} {:02x} {:02x} {:02x}",
                desc8[0], desc8[1], desc8[2], desc8[3], desc8[4], desc8[5], desc8[6], desc8[7]
            );
            let vid = u16::from_le_bytes([desc8[2], desc8[3]]);
            let pid = u16::from_le_bytes([desc8[4], desc8[5]]);
            let max_pkt0 = desc8[7] as u16;
            log::info!(
                "[UHCI] Port {} device VID={:04x} PID={:04x} max_pkt0={}",
                port,
                vid,
                pid,
                max_pkt0
            );

            // Get full 18-byte device descriptor
            let get_desc_18 = [0x80u8, 0x06, 0x00, 0x01, 0x00, 0x00, 18, 0x00];
            let mut dev_desc = [0u8; 18];
            let _ = unsafe {
                self.ctrl_transfer(
                    port,
                    &get_desc_18,
                    Some(&mut dev_desc),
                    18,
                    addr,
                    max_pkt0 as u32,
                    low_speed,
                )
            };

            // Set configuration (value=1)
            let set_config = [0x00u8, 0x09, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00];
            let _ = unsafe {
                self.ctrl_transfer(port, &set_config, None, 0, addr, max_pkt0 as u32, low_speed)
            };

            // EHCI/UHCI have no bulk endpoint plumbing yet: HID only.
            crate::hardware::usb::hid::enumerate_device(port, addr as u8, &dev_desc);

            usb_address += 1;
        }
    }
}

static UHCI_CONTROLLERS: Mutex<Vec<Arc<UhciController>>> = Mutex::new(Vec::new());
static UHCI_INITIALIZED: AtomicBool = AtomicBool::new(false);

/// Performs the init operation.
pub fn init() {
    log::info!("[UHCI] Scanning for UHCI controllers...");

    let candidates = pci::probe_all(ProbeCriteria {
        vendor_id: None,
        device_id: None,
        class_code: Some(0x0C),
        subclass: Some(0x03),
        prog_if: Some(0x00),
    });

    crate::e9_mark!(b'q');
    crate::e9_mark!(b'0' + candidates.len() as u8);
    crate::e9_mark!(b'\n');
    for pci_dev in candidates.into_iter() {
        log::info!(
            "UHCI: Found controller at {:?} (VEN:{:04x} DEV:{:04x})",
            pci_dev.address,
            pci_dev.vendor_id,
            pci_dev.device_id
        );

        pci_dev.enable_bus_master();
        pci_dev.enable_io_space();

        match unsafe { UhciController::new(pci_dev) } {
            Ok(controller) => {
                log::info!("[UHCI] Initialized with {} ports", controller.port_count());
                crate::e9_mark!(b'Q');
                crate::e9_mark!(b'0' + controller.port_count() as u8);
                crate::e9_mark!(b'\n');
                controller.enumerate_all_ports();
                UHCI_CONTROLLERS.lock().push(controller);
            }
            Err(e) => {
                log::warn!("UHCI: Failed to initialize controller: {}", e);
            }
        }
    }

    UHCI_INITIALIZED.store(true, Ordering::SeqCst);
    log::info!(
        "[UHCI] Found {} controller(s)",
        UHCI_CONTROLLERS.lock().len()
    );
}

/// Returns controller.
pub fn get_controller(index: usize) -> Option<Arc<UhciController>> {
    UHCI_CONTROLLERS.lock().get(index).cloned()
}

/// Returns whether available.
pub fn is_available() -> bool {
    UHCI_INITIALIZED.load(Ordering::Relaxed)
}
