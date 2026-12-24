//! s9vm : pure model of the guest 8259A programmable interrupt controller.
//!
//! A PC-compatible guest expects two cascaded 8259A chips (master on ports
//! `0x20`/`0x21`, slave on `0xA0`/`0xA1`). This module models the
//! architectural state and the command sequences needed to emulate those port
//! accesses and to decide which vector (if any) the guest should receive.
//!
//! It touches no hardware: the kernel calls [`Pic::write_command`],
//! [`Pic::write_data`], [`Pic::read_command`], [`Pic::read_data`] when the
//! guest accesses the PIC ports, and [`Pic::raise`] / [`Pic::acknowledge`] to
//! follow interrupt delivery.
//!
//! The model is intentionally simple but faithful for a single-CPU guest:
//! fixed priority (IR0 highest), ICW1-ICW4 initialisation (including automatic
//! EOI), OCW1 (mask), OCW2 (EOI and specific EOI; rotation is accepted but
//! does not change the fixed priority), OCW3 (read IRR/ISR, poll mode), and
//! the master/slave cascade on IR2.

/// Port offsets for the two chips.
pub mod port {
    /// Master command port (OCW1..OCW3 write, IRR/ISR read).
    pub const MASTER_COMMAND: u16 = 0x20;
    /// Master data port (ICW2..ICW4, OCW1 mask).
    pub const MASTER_DATA: u16 = 0x21;
    /// Slave command port.
    pub const SLAVE_COMMAND: u16 = 0xA0;
    /// Slave data port.
    pub const SLAVE_DATA: u16 = 0xA1;
}

/// Cascade input of the master connected to the slave (IR2).
pub const CASCADE_IRQ: u8 = 2;

/// One 8259A chip.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Chip {
    /// Interrupt request register.
    irr: u8,
    /// In-service register.
    isr: u8,
    /// Interrupt mask register.
    imr: u8,
    /// Vector base programmed by ICW2.
    vector_base: u8,
    /// Single mode (ICW1 bit 1): no cascade.
    single: bool,
    /// Level-triggered mode (ICW1 bit 3).
    level_triggered: bool,
    /// ICW4 was requested (ICW1 bit 0).
    needs_icw4: bool,
    /// Automatic EOI mode (ICW4 bit 1): the in-service bit is cleared by the
    /// acknowledge cycle, so the guest does not send an EOI.
    auto_eoi: bool,
    /// Initialisation step: 0 = ready for ICW1, 1 = expect ICW2, 2 = expect
    /// ICW3, 3 = expect ICW4.
    init_step: u8,
    /// Ready for OCW3 (bit 3 of OCW3 was written last).
    ocw3_selected: bool,
    /// OCW3 read register: false = IRR, true = ISR.
    read_isr: bool,
    /// OCW3 poll mode.
    poll_mode: bool,
    /// OCW3 special mask mode.
    special_mask: bool,
}

impl Chip {
    /// Creates a chip in the reset state (all masked, no vector base).
    pub const fn new() -> Self {
        Self {
            irr: 0,
            isr: 0,
            imr: 0xFF,
            vector_base: 0,
            single: false,
            level_triggered: false,
            needs_icw4: false,
            auto_eoi: false,
            init_step: 0,
            ocw3_selected: false,
            read_isr: false,
            poll_mode: false,
            special_mask: false,
        }
    }

    /// Creates a chip already programmed the way PC firmware leaves it.
    ///
    /// `vector_base` is the ICW2 value (`0x08` for the master, `0x70` for the
    /// slave) and `imr` the mask a booting DOS machine runs with.
    pub const fn programmed(vector_base: u8, imr: u8) -> Self {
        Self {
            irr: 0,
            isr: 0,
            imr,
            vector_base,
            single: false,
            level_triggered: false,
            needs_icw4: false,
            auto_eoi: false,
            init_step: 0,
            ocw3_selected: false,
            read_isr: false,
            poll_mode: false,
            special_mask: false,
        }
    }

    /// True while the initialisation sequence is in progress.
    pub const fn initializing(&self) -> bool {
        self.init_step != 0
    }

    /// Current vector base (ICW2), typically `0x08` for the master.
    pub const fn vector_base(&self) -> u8 {
        self.vector_base
    }

    /// Current interrupt mask.
    pub const fn mask(&self) -> u8 {
        self.imr
    }

    /// Requests currently pending.
    pub const fn irr(&self) -> u8 {
        self.irr
    }

    /// Requests currently in service.
    pub const fn isr(&self) -> u8 {
        self.isr
    }

    /// Raises (asserts) one IRQ line.
    pub fn raise(&mut self, irq: u8) {
        if irq < 8 {
            self.irr |= 1 << irq;
        }
    }

    /// Lowers (deasserts) one IRQ line.
    ///
    /// In level-triggered mode the request exists while the line is high, so
    /// deasserting it withdraws a request that was not acknowledged yet. In
    /// edge-triggered mode : the PC default : the request was latched by the
    /// rising edge and stays in the `IRR` until the processor acknowledges it,
    /// even if the line is already low again: a device pulse must not be lost
    /// because it was serviced later (masked line, or a guest that has not
    /// unmasked the pair yet).
    pub fn lower(&mut self, irq: u8) {
        if irq < 8 && self.level_triggered {
            self.irr &= !(1 << irq);
        }
    }

    /// Masked request with the highest priority (lowest IRQ number), if any.
    ///
    /// Fixed-priority arbitration: while a request is in service, only a
    /// strictly higher-priority request may be acknowledged. Without this rule
    /// the runner would deliver the same `IRQ0` again before the guest has run
    /// its handler's `EOI`, nesting interrupts the real 8259 would mask.
    fn highest_pending(&self) -> Option<u8> {
        let mut eligible = self.irr & !self.imr & !self.isr;
        if eligible == 0 {
            return None;
        }
        if self.isr != 0 {
            let in_service = self.isr.trailing_zeros() as u8;
            eligible &= (1u8 << in_service) - 1;
        }
        if eligible == 0 {
            None
        } else {
            Some(eligible.trailing_zeros() as u8)
        }
    }

    /// Highest-priority deliverable IRQ without modifying the state.
    pub fn pending_irq(&self) -> Option<u8> {
        self.highest_pending()
    }

    /// Withdraws a request, including a stale cascade request.
    pub fn clear_request(&mut self, irq: u8) {
        if irq < 8 {
            self.irr &= !(1 << irq);
        }
    }

    /// Accepts the highest-priority pending request: moves it from IRR to ISR
    /// and returns its vector, or `None` when nothing is deliverable.
    ///
    /// In automatic-EOI mode (ICW4 bit 1) the request is not left in service:
    /// the chip clears it during the acknowledge cycle, exactly like the real
    /// 8259A.
    pub fn acknowledge(&mut self) -> Option<u8> {
        let irq = self.highest_pending()?;
        self.irr &= !(1 << irq);
        if !self.auto_eoi {
            self.isr |= 1 << irq;
        }
        Some(self.vector_base.wrapping_add(irq))
    }

    /// Highest in-service IRQ (lowest number), if any.
    fn highest_in_service(&self) -> Option<u8> {
        if self.isr == 0 {
            None
        } else {
            Some(self.isr.trailing_zeros() as u8)
        }
    }

    /// Non-specific EOI: clears the highest in-service request.
    pub fn eoi(&mut self) {
        if let Some(irq) = self.highest_in_service() {
            self.isr &= !(1 << irq);
        }
    }

    /// Specific EOI: clears the given in-service request.
    pub fn eoi_specific(&mut self, irq: u8) {
        if irq < 8 {
            self.isr &= !(1 << irq);
        }
    }

    /// Writes the command port (OCW1 is written to the data port, so this
    /// port handles ICW1 and OCW2/OCW3).
    pub fn write_command(&mut self, value: u8) {
        if value & 0x10 != 0 {
            // ICW1: start the initialisation sequence.
            self.imr = 0xFF;
            self.isr = 0;
            self.irr = 0;
            self.single = value & 0x02 != 0;
            self.level_triggered = value & 0x08 != 0;
            self.needs_icw4 = value & 0x01 != 0;
            self.init_step = 1;
            self.ocw3_selected = false;
            return;
        }
        if self.initializing() {
            return;
        }
        if value & 0x08 != 0 {
            // OCW3: bit 3 set and bit 4 clear (ICW1 was handled above).
            // Bit 0 selects IRR (0) or ISR (1), bit 2 is the poll command,
            // bit 1 enables special-mask-mode updates (bit 6 = SMM value).
            self.ocw3_selected = true;
            self.read_isr = value & 0x01 != 0;
            if value & 0x04 != 0 {
                self.poll_mode = true;
                self.read_isr = true;
            }
            if value & 0x02 != 0 {
                self.special_mask = value & 0x40 != 0;
            }
            return;
        }
        if value & 0x18 == 0 {
            // OCW2: bits 7:5 are R, SL, EOI. Only EOI (bit 5) ends an
            // interrupt; the rotate/set-priority encodings with EOI clear
            // (`0x00`, `0x02`, `0x04`, `0x06`, `0x80`, `0x82`, `0x84`, `0x86`)
            // must not touch the in-service register. With SL set the L2:0
            // field names the IRQ, otherwise the highest-priority one is
            // meant. Rotation is not modelled: priority stays fixed.
            if value & 0x20 != 0 {
                if value & 0x40 != 0 {
                    self.eoi_specific(value & 0x07);
                } else {
                    self.eoi();
                }
            }
        }
    }

    /// Writes the data port: ICW2..ICW4 during initialisation, OCW1 otherwise.
    pub fn write_data(&mut self, value: u8) {
        match self.init_step {
            1 => {
                self.vector_base = value & 0xF8;
                self.init_step = 2;
            }
            2 => {
                // ICW3: cascade wiring, not needed for a single slave.
                self.init_step = if self.needs_icw4 { 3 } else { 0 };
            }
            3 => {
                // ICW4: 8086 mode is expected. Automatic EOI (bit 1) is
                // modelled; the special fully nested mode (bit 4) and the
                // buffered modes are not: the chip keeps its fixed-priority
                // behaviour.
                self.auto_eoi = value & 0x02 != 0;
                self.init_step = 0;
            }
            _ => {
                self.imr = value;
            }
        }
    }

    /// Reads the command port (IRR/ISR, or the poll status).
    pub fn read_command(&mut self) -> u8 {
        if self.poll_mode {
            self.poll_mode = false;
            return match self.highest_pending() {
                Some(irq) => irq | 0x80,
                None => 0,
            };
        }
        if self.ocw3_selected && self.read_isr {
            self.isr
        } else {
            self.irr
        }
    }

    /// Reads the data port (IMR).
    pub fn read_data(&self) -> u8 {
        self.imr
    }
}

/// Cascaded pair of 8259A chips of one guest machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pic {
    master: Chip,
    slave: Chip,
}

impl Pic {
    /// Creates a PC-compatible pair (master vector base 0x08, slave base 0x70).
    pub const fn new() -> Self {
        Self {
            master: Chip::new(),
            slave: Chip::new(),
        }
    }

    /// Pair in the state a PC firmware hands to the boot sector.
    ///
    /// The master is initialised to vectors `0x08..=0x0F` with the timer
    /// (`IR0`), keyboard (`IR1`) and cascade (`IR2`) lines unmasked, exactly like
    /// a BIOS that keeps the 18.2 Hz tick running for the boot loader; the slave
    /// is initialised to vectors `0x70..=0x77` and stays fully masked until the
    /// guest enables a device on it.
    pub const fn bios_default() -> Self {
        Self {
            master: Chip::programmed(0x08, 0xF8),
            slave: Chip::programmed(0x70, 0xFF),
        }
    }

    /// Serialises both 8259A chips for snapshot/migration.
    pub fn snapshot_state(&self) -> alloc::vec::Vec<u8> {
        fn encode(chip: &Chip, out: &mut alloc::vec::Vec<u8>) {
            out.push(chip.irr);
            out.push(chip.isr);
            out.push(chip.imr);
            out.push(chip.vector_base);
            out.push(u8::from(chip.single));
            out.push(u8::from(chip.level_triggered));
            out.push(u8::from(chip.needs_icw4));
            out.push(u8::from(chip.auto_eoi));
            out.push(chip.init_step);
            out.push(u8::from(chip.ocw3_selected));
            out.push(u8::from(chip.read_isr));
            out.push(u8::from(chip.poll_mode));
            out.push(u8::from(chip.special_mask));
        }
        let mut out = alloc::vec::Vec::with_capacity(26);
        encode(&self.master, &mut out);
        encode(&self.slave, &mut out);
        out
    }

    /// Restores both chips from [`Self::snapshot_state`].
    pub fn restore_state(&mut self, bytes: &[u8]) -> bool {
        if bytes.len() != 26 {
            return false;
        }
        fn decode(bytes: &[u8]) -> Chip {
            Chip {
                irr: bytes[0],
                isr: bytes[1],
                imr: bytes[2],
                vector_base: bytes[3],
                single: bytes[4] != 0,
                level_triggered: bytes[5] != 0,
                needs_icw4: bytes[6] != 0,
                auto_eoi: bytes[7] != 0,
                init_step: bytes[8],
                ocw3_selected: bytes[9] != 0,
                read_isr: bytes[10] != 0,
                poll_mode: bytes[11] != 0,
                special_mask: bytes[12] != 0,
            }
        }
        self.master = decode(&bytes[..13]);
        self.slave = decode(&bytes[13..26]);
        true
    }

    /// Master chip state.
    pub const fn master(&self) -> &Chip {
        &self.master
    }

    /// Slave chip state.
    pub const fn slave(&self) -> &Chip {
        &self.slave
    }

    /// Port range served by the PIC: (`0x20`, `0x21`, `0xA0`, `0xA1`).
    pub const fn handles_port(port: u16) -> bool {
        matches!(
            port,
            port::MASTER_COMMAND | port::MASTER_DATA | port::SLAVE_COMMAND | port::SLAVE_DATA
        )
    }

    /// Writes to a PIC port. Returns `false` if the port is not a PIC port.
    pub fn write(&mut self, port: u16, value: u8) -> bool {
        match port {
            port::MASTER_COMMAND => self.master.write_command(value),
            port::MASTER_DATA => self.master.write_data(value),
            port::SLAVE_COMMAND => self.slave.write_command(value),
            port::SLAVE_DATA => self.slave.write_data(value),
            _ => return false,
        };
        self.sync_cascade();
        true
    }

    /// Reads from a PIC port. Returns `None` if the port is not a PIC port.
    pub fn read(&mut self, port: u16) -> Option<u8> {
        match port {
            port::MASTER_COMMAND => Some(self.master.read_command()),
            port::MASTER_DATA => Some(self.master.read_data()),
            port::SLAVE_COMMAND => Some(self.slave.read_command()),
            port::SLAVE_DATA => Some(self.slave.read_data()),
            _ => None,
        }
    }

    /// Raises an IRQ line (0..15).
    pub fn raise(&mut self, irq: u8) {
        if irq < 8 {
            self.master.raise(irq);
        } else if irq < 16 {
            self.slave.raise(irq - 8);
        }
        self.sync_cascade();
    }

    /// Lowers an IRQ line (0..15).
    pub fn lower(&mut self, irq: u8) {
        if irq < 8 {
            self.master.lower(irq);
        } else if irq < 16 {
            self.slave.lower(irq - 8);
        }
        self.sync_cascade();
    }

    /// Asserts the master's cascade input only while the slave can deliver.
    fn sync_cascade(&mut self) {
        if self.slave.pending_irq().is_some() {
            self.master.raise(CASCADE_IRQ);
        } else {
            // Edge-triggered `lower` does not withdraw a latched request.
            self.master.clear_request(CASCADE_IRQ);
        }
    }

    /// True when a request would be acknowledged by [`Self::acknowledge`].
    ///
    /// This is the non-destructive form used by a runner that wants to check
    /// the guest interrupt state before taking the request out of the `IRR`.
    pub fn has_pending(&self) -> bool {
        if let Some(irq) = self.master.pending_irq() {
            return irq != CASCADE_IRQ || self.slave.pending_irq().is_some();
        }
        self.slave.pending_irq().is_some()
            && self.master.imr & (1 << CASCADE_IRQ) == 0
            && self.master.isr & (1 << CASCADE_IRQ) == 0
    }

    /// Accepts the highest-priority request across both chips.
    ///
    /// The slave is serviced through the master's cascade input, so a pending
    /// slave request is reported with the slave's vector while both in-service
    /// registers are updated.
    pub fn acknowledge(&mut self) -> Option<u8> {
        loop {
            self.sync_cascade();
            let master_ready = self.master.pending_irq();
            let slave_ready = self.slave.pending_irq();
            let higher_master = master_ready.is_some_and(|irq| irq < CASCADE_IRQ)
                || self
                    .master
                    .highest_in_service()
                    .is_some_and(|irq| irq < CASCADE_IRQ);

            // Priority order across the cascade: master IR0/IR1, then the slave
            // (through IR2), then master IR3..IR7.
            if slave_ready.is_some()
                && self.master.imr & (1 << CASCADE_IRQ) == 0
                && self.master.isr & (1 << CASCADE_IRQ) == 0
                && !higher_master
            {
                let vector = self.slave.acknowledge()?;
                self.master.acknowledge();
                self.sync_cascade();
                return Some(vector);
            }
            if master_ready == Some(CASCADE_IRQ) {
                // Never acknowledge a cascade input with no deliverable slave.
                self.master.clear_request(CASCADE_IRQ);
                continue;
            }
            return self.master.acknowledge();
        }
    }

    /// Non-specific EOI for the interrupt currently being returned from.
    ///
    /// An EOI must clear the in-service bit of the interrupt that is ending.
    /// Without an explicit vector, the model uses the 8259A priority order:
    /// the slave is only serviced through the master's cascade input (IR2), so
    /// a slave request is the one to clear when the master has no IR0/IR1 in
    /// service; otherwise the master's highest-priority in-service request is
    /// cleared.
    ///
    /// Taking "the slave has something in service" as the only criterion (the
    /// previous behaviour) cleared a slave bit when the guest was in fact
    /// returning from a nested master IRQ0/IR1, which left the master bit set
    /// (blocking every lower line) and let the still-running slave handler be
    /// re-entered. When the last slave request leaves service the EOI is
    /// forwarded to the master's cascade bit.
    pub fn eoi(&mut self) {
        if self.slave.isr != 0 && self.master.isr & 0x03 == 0 {
            self.slave.eoi();
            if self.slave.isr == 0 {
                self.master.eoi_specific(CASCADE_IRQ);
            }
        } else {
            self.master.eoi();
        }
        self.sync_cascade();
    }
}

impl Default for Pic {
    fn default() -> Self {
        Self::new()
    }
}
