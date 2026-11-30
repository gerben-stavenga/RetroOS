//! Ring-3 virtual COM1 (16550 UART + INT 14h), backed by the OS `/dev/serial` fd.

use crate::{SYS_CLOSE, SYS_OPEN, SYS_READ, SYS_WRITE, os_syscall3};

const O_RDWR: u32 = 2;

#[derive(Clone, Copy)]
struct Ring16 {
    buf: [u8; 16],
    head: u8,
    len: u8,
}

impl Ring16 {
    const fn new() -> Self {
        Self {
            buf: [0; 16],
            head: 0,
            len: 0,
        }
    }
    #[inline]
    fn len(&self) -> usize {
        self.len as usize
    }
    #[inline]
    fn is_empty(&self) -> bool {
        self.len == 0
    }
    #[inline]
    fn clear(&mut self) {
        self.head = 0;
        self.len = 0;
    }
    #[inline]
    fn push_back(&mut self, b: u8) -> bool {
        if self.len >= 16 {
            return false;
        }
        let idx = ((self.head as usize) + (self.len as usize)) & 15;
        self.buf[idx] = b;
        self.len += 1;
        true
    }
    #[inline]
    fn pop_front(&mut self) -> Option<u8> {
        if self.len == 0 {
            return None;
        }
        let b = self.buf[self.head as usize];
        self.head = (self.head + 1) & 15;
        self.len -= 1;
        Some(b)
    }
    #[inline]
    fn copy_out(&self, dst: &mut [u8; 16]) -> usize {
        let n = self.len as usize;
        for i in 0..n {
            dst[i] = self.buf[((self.head as usize) + i) & 15];
        }
        n
    }
    #[inline]
    fn consume(&mut self, n: usize) {
        let take = n.min(self.len as usize);
        self.head = ((self.head as usize + take) & 15) as u8;
        self.len -= take as u8;
    }
}

struct Uart {
    divisor: u16,
    ier: u8,
    lcr: u8,
    mcr: u8,
    scratch: u8,
    fifo: bool,
    rx: Ring16,
    tx: Ring16,
    overrun: bool,
    thre: bool,
    modem: u8,
    delta: u8,
    irq: bool,
    active: bool,
    /// `0` = detached; `fd + 1` = open `/dev/serial` descriptor.
    fd_plus_one: u32,
}

impl Uart {
    const fn new() -> Self {
        Self {
            divisor: 12,
            ier: 0,
            lcr: 0,
            mcr: 0,
            scratch: 0,
            fifo: false,
            rx: Ring16::new(),
            tx: Ring16::new(),
            overrun: false,
            thre: true,
            modem: 0,
            delta: 0,
            irq: false,
            active: false,
            fd_plus_one: 0,
        }
    }

    #[inline]
    fn loopback(&self) -> bool {
        self.mcr & 0x10 != 0
    }

    #[inline]
    fn capacity(&self) -> usize {
        if self.fifo { 16 } else { 1 }
    }

    fn receive(&mut self, byte: u8) {
        if self.rx.len() < self.capacity() {
            let _ = self.rx.push_back(byte);
        } else {
            self.overrun = true;
        }
    }

    fn detach_and_reset(&mut self) {
        if self.fd_plus_one != 0 {
            let fd = self.fd_plus_one - 1;
            self.fd_plus_one = 0;
            let _ = os_syscall3(SYS_CLOSE, fd, 0, 0);
        }
        self.rx.clear();
        self.tx.clear();
        self.overrun = false;
        self.thre = true;
    }

    fn sync(&mut self) {
        if !self.active {
            return;
        }
        if self.loopback() {
            let modem = ((self.mcr & 2) << 3)
                | ((self.mcr & 1) << 5)
                | ((self.mcr & 4) << 4)
                | ((self.mcr & 8) << 4);
            self.update_modem(modem);
            return;
        }

        if self.fd_plus_one == 0 {
            let path = b"/dev/serial";
            let rc = os_syscall3(SYS_OPEN, path.as_ptr() as u32, path.len() as u32, O_RDWR);
            if rc >= 0 {
                self.fd_plus_one = (rc as u32) + 1;
            }
        }

        if self.fd_plus_one == 0 {
            self.update_modem(0);
            return;
        }

        let fd = self.fd_plus_one - 1;
        // Flush TX bytes to `/dev/serial`.
        if !self.tx.is_empty() {
            let mut out = [0u8; 16];
            let n = self.tx.copy_out(&mut out);
            let rc = os_syscall3(SYS_WRITE, fd, out.as_ptr() as u32, n as u32);
            if rc < 0 {
                self.detach_and_reset();
                self.update_modem(0);
                return;
            }
            if rc > 0 {
                self.tx.consume(rc as usize);
                if self.tx.is_empty() {
                    self.thre = true;
                }
            }
        }

        // Pull available RX bytes (or 0-length read to verify link/epoch).
        let want = self.capacity().saturating_sub(self.rx.len());
        let mut inp = [0u8; 16];
        let rc = os_syscall3(SYS_READ, fd, inp.as_mut_ptr() as u32, want as u32);
        if rc < 0 {
            self.detach_and_reset();
            self.update_modem(0);
            return;
        }
        for &b in &inp[..(rc as usize).min(want)] {
            self.receive(b);
        }
        self.update_modem(0xB0);
    }

    fn update_modem(&mut self, value: u8) {
        let changed = self.modem ^ value;
        self.delta |= (changed >> 4) & 0x0B;
        if self.modem & 0x40 != 0 && value & 0x40 == 0 {
            self.delta |= 4;
        }
        self.modem = value;
    }

    fn reason(&self) -> u8 {
        if self.ier & 4 != 0 && self.overrun {
            6
        } else if self.ier & 1 != 0 && !self.rx.is_empty() {
            4
        } else if self.ier & 2 != 0 && self.thre {
            2
        } else if self.ier & 8 != 0 && self.delta != 0 {
            0
        } else {
            1
        }
    }

    fn poll_irq(&mut self) -> bool {
        if !self.active {
            return false;
        }
        self.sync();
        let pending = self.mcr & 8 != 0 && self.reason() != 1;
        let edge = pending && !self.irq;
        self.irq = pending;
        edge
    }

    fn refresh_irq(&mut self) {
        if self.mcr & 8 == 0 || self.reason() == 1 {
            self.irq = false;
        }
    }

    fn read(&mut self, register: u16) -> u8 {
        self.active = true;
        self.sync();
        let value = match register {
            0 if self.lcr & 0x80 != 0 => self.divisor as u8,
            1 if self.lcr & 0x80 != 0 => (self.divisor >> 8) as u8,
            0 => self.rx.pop_front().unwrap_or(0),
            1 => self.ier,
            2 => {
                let reason = self.reason();
                if reason == 2 {
                    self.thre = false;
                }
                reason | if self.fifo { 0xC0 } else { 0 }
            }
            3 => self.lcr,
            4 => self.mcr,
            5 => {
                let value = (0x60 * u8::from(self.tx.is_empty()))
                    | u8::from(!self.rx.is_empty())
                    | (u8::from(self.overrun) << 1);
                self.overrun = false;
                value
            }
            6 => {
                let value = self.modem | self.delta;
                self.delta = 0;
                value
            }
            7 => self.scratch,
            _ => 0xFF,
        };
        self.refresh_irq();
        value
    }

    fn write(&mut self, register: u16, value: u8) {
        self.active = true;
        self.sync();
        match register {
            0 if self.lcr & 0x80 != 0 => self.divisor = (self.divisor & 0xFF00) | u16::from(value),
            1 if self.lcr & 0x80 != 0 => {
                self.divisor = (self.divisor & 0x00FF) | (u16::from(value) << 8)
            }
            0 => {
                self.thre = false;
                if self.loopback() {
                    self.receive(value);
                    self.thre = true;
                } else {
                    let _ = self.tx.push_back(value);
                }
            }
            1 => {
                if self.ier & 2 == 0 && value & 2 != 0 && self.tx.is_empty() {
                    self.thre = true;
                }
                self.ier = value & 0x0F;
            }
            2 => {
                if self.fifo != (value & 1 != 0) || value & 2 != 0 {
                    self.rx.clear();
                    self.overrun = false;
                }
                if value & 4 != 0 {
                    self.tx.clear();
                    self.thre = true;
                }
                self.fifo = value & 1 != 0;
            }
            3 => self.lcr = value,
            4 => self.mcr = value & 0x1F,
            7 => self.scratch = value,
            _ => {}
        }
        self.sync();
        self.refresh_irq();
    }
}

static mut UART: Uart = Uart::new();

#[inline]
fn uart_mut() -> &'static mut Uart {
    unsafe { &mut *(&raw mut UART) }
}

pub(crate) fn read(register: u16) -> u8 {
    uart_mut().read(register)
}

pub(crate) fn write(register: u16, value: u8) {
    uart_mut().write(register, value);
}

pub(crate) fn poll_irq() -> bool {
    uart_mut().poll_irq()
}

/// BIOS `INT 14h` COM1 service. Returns `true` if IRQ4 edge rose.
pub(crate) fn int14(eax: &mut u32, edx: u32) -> bool {
    let u = uart_mut();
    let function = ((*eax) >> 8) as u8;
    if (edx as u16) != 0 {
        *eax = (*eax & !0xFF00) | 0x8000;
    } else {
        let mut timeout = false;
        match function {
            0 => {
                let format = *eax as u8;
                let divisor = [1047u16, 768, 384, 192, 96, 48, 24, 12][(format >> 5) as usize];
                u.write(3, 0x80);
                u.write(0, divisor as u8);
                u.write(1, (divisor >> 8) as u8);
                u.write(3, format & 0x1F);
                u.write(1, 0);
                u.write(4, 3);
            }
            1 => {
                if u.read(5) & 0x20 != 0 {
                    u.write(0, *eax as u8);
                } else {
                    timeout = true;
                }
            }
            2 => {
                if u.read(5) & 1 != 0 {
                    *eax = (*eax & !0xFF) | u32::from(u.read(0));
                } else {
                    timeout = true;
                }
            }
            3 => {}
            _ => timeout = true,
        }
        let status = u.read(5) | if timeout { 0x80 } else { 0 };
        if function == 0 || function == 3 {
            *eax = (*eax & !0xFF) | u32::from(u.read(6));
        }
        *eax = (*eax & !0xFF00) | (u32::from(status) << 8);
    }
    u.poll_irq()
}
