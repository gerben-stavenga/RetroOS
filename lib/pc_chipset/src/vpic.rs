//! Virtual cascaded 8259 PIC (shared `#[repr(C)]` layout between `DOS.DLL` and kernel).

#[inline]
fn lowest_set(bits: u8) -> Option<u8> {
    (bits != 0).then(|| bits.trailing_zeros() as u8)
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Pic8259 {
    irr: u8,
    isr: u8,
    imr: u8,
    vector_base: u8,
    read_isr: u8,
}

impl Pic8259 {
    const fn new(vector_base: u8) -> Self {
        Self { irr: 0, isr: 0, imr: 0, vector_base, read_isr: 0 }
    }

    fn peek(&self) -> Option<u8> {
        let win = lowest_set(self.irr & !self.imr)?;
        match lowest_set(self.isr) {
            Some(svc) if win >= svc => None,
            _ => Some(win),
        }
    }

    fn write_cmd(&mut self, val: u8) -> Option<u8> {
        if val & 0x18 == 0x08 {
            // OCW3: bits 1:0 = 10b reads IRR, 11b reads ISR.
            match val & 0x03 {
                0x02 => self.read_isr = 0,
                0x03 => self.read_isr = 1,
                _ => {}
            }
            return None;
        }
        if val & 0x18 != 0 {
            return None;
        }
        // OCW2: EOI commands.
        match val & 0xE0 {
            0x20 | 0xA0 => {
                let line = lowest_set(self.isr)?;
                self.isr &= !(1 << line);
                Some(line)
            }
            0x60 | 0xE0 => {
                let line = val & 0x07;
                let was_in_service = self.isr & (1 << line) != 0;
                self.isr &= !(1 << line);
                was_in_service.then_some(line)
            }
            _ => None,
        }
    }

    fn read_cmd(&self) -> u8 {
        if self.read_isr != 0 { self.isr } else { self.irr }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct VirtualPic {
    master: Pic8259,
    slave: Pic8259,
}

const CASCADE_LINE: u8 = 2;

impl VirtualPic {
    pub const fn new() -> Self {
        Self {
            master: Pic8259::new(0x08),
            slave: Pic8259::new(0x70),
        }
    }

    pub fn raise(&mut self, irq: u8) {
        if irq < 8 {
            self.master.irr |= 1 << irq;
        } else if irq < 16 {
            self.slave.irr |= 1 << (irq - 8);
        }
    }

    pub fn clear_request(&mut self, irq: u8) {
        if irq < 8 {
            self.master.irr &= !(1 << irq);
        } else if irq < 16 {
            self.slave.irr &= !(1 << (irq - 8));
        }
    }

    pub fn is_requested(&self, irq: u8) -> bool {
        if irq < 8 {
            self.master.irr & (1 << irq) != 0
        } else if irq < 16 {
            self.slave.irr & (1 << (irq - 8)) != 0
        } else {
            false
        }
    }

    pub fn in_service(&self, irq: u8) -> bool {
        if irq < 8 {
            self.master.isr & (1 << irq) != 0
        } else if irq < 16 {
            self.slave.isr & (1 << (irq - 8)) != 0
        } else {
            false
        }
    }

    pub fn peek(&self) -> Option<u8> {
        let cascade = if self.slave.peek().is_some() { 1 << CASCADE_LINE } else { 0 };
        let candidates = (self.master.irr | cascade) & !self.master.imr;
        let win = lowest_set(candidates)?;
        if let Some(svc) = lowest_set(self.master.isr)
            && win >= svc
        {
            return None;
        }
        if win == CASCADE_LINE {
            self.slave.peek().map(|s| 8 + s)
        } else {
            Some(win)
        }
    }

    pub fn has_deliverable(&self) -> bool {
        self.peek().is_some()
    }

    pub fn ack(&mut self, irq: u8) {
        if irq < 8 {
            self.master.irr &= !(1 << irq);
            self.master.isr |= 1 << irq;
        } else if irq < 16 {
            self.slave.irr &= !(1 << (irq - 8));
            self.slave.isr |= 1 << (irq - 8);
            self.master.isr |= 1 << CASCADE_LINE;
        }
    }

    pub fn master_ocw2(&mut self, val: u8) -> Option<u8> {
        self.master.write_cmd(val)
    }

    pub fn slave_ocw2(&mut self, val: u8) -> Option<u8> {
        self.slave.write_cmd(val).map(|line| 8 + line)
    }

    pub fn master_read_cmd(&self) -> u8 {
        self.master.read_cmd()
    }

    pub fn slave_read_cmd(&self) -> u8 {
        self.slave.read_cmd()
    }

    pub fn set_master_imr(&mut self, v: u8) {
        self.master.imr = v;
    }

    pub fn set_slave_imr(&mut self, v: u8) {
        self.slave.imr = v;
    }

    pub fn master_imr(&self) -> u8 {
        self.master.imr
    }
    pub fn slave_imr(&self) -> u8 {
        self.slave.imr
    }

    #[inline]
    pub fn irr_mask(&self) -> u16 {
        u16::from(self.master.irr) | (u16::from(self.slave.irr) << 8)
    }

    pub fn debug_state(&self) -> (u8, u8, u8, u8, u8, u8) {
        (
            self.master.irr, self.master.isr, self.master.imr,
            self.slave.irr, self.slave.isr, self.slave.imr,
        )
    }
}
