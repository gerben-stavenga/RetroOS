//! Virtual PS/2 keyboard controller (shared `#[repr(C)]` layout between `DOS.DLL` and kernel).

const KBD_BUF_SIZE: usize = 32;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct VirtualKeyboard {
    last_surface_ns: u64,
    head: u32,
    tail: u32,
    buffer: [u8; KBD_BUF_SIZE],
    pub port60: u8,
    pub port61: u8,
    pub obf: u8,
    awaiting_cmd_param: u8,
}

impl VirtualKeyboard {
    pub const fn new() -> Self {
        Self {
            last_surface_ns: 0,
            head: 0,
            tail: 0,
            buffer: [0; KBD_BUF_SIZE],
            port60: 0,
            port61: 0,
            obf: 0,
            awaiting_cmd_param: 0,
        }
    }

    fn queue_scancode(&mut self, scancode: u8) {
        let next = ((self.tail as usize) + 1) % KBD_BUF_SIZE;
        if next == self.head as usize {
            return;
        }
        self.buffer[self.tail as usize] = scancode;
        self.tail = next as u32;
    }

    pub fn push(&mut self, scancode: u8) {
        self.queue_scancode(scancode);
    }

    /// Encode one atomic physical key press/release into PS/2 Set-1 bytes at
    /// the emulated 8042 boundary. Extended keys (`code & 0x80 != 0`) reserve
    /// both FIFO slots atomically so an `0xE0` prefix can never be split from
    /// its payload byte.
    pub fn push_key(&mut self, code: u8, pressed: bool) {
        let extended = (code & 0x80) != 0;
        let used = (self.tail as usize + KBD_BUF_SIZE - self.head as usize) % KBD_BUF_SIZE;
        let free = (KBD_BUF_SIZE - 1) - used;
        let needed = if extended { 2 } else { 1 };
        if free < needed {
            return;
        }
        if extended {
            self.queue_scancode(0xE0);
        }
        let scan = code & 0x7F;
        self.queue_scancode(if pressed { scan } else { scan | 0x80 });
    }

    pub fn next_deadline(&self) -> Option<u64> {
        (self.obf == 0 && self.head != self.tail)
            .then(|| self.last_surface_ns.saturating_add(1_000_000))
    }

    pub fn try_surface(&mut self, now_ns: u64) -> bool {
        if self.obf != 0
            || self.head == self.tail
            || now_ns.saturating_sub(self.last_surface_ns) < 1_000_000
        {
            return false;
        }
        let sc = self.buffer[self.head as usize];
        self.head = (((self.head as usize) + 1) % KBD_BUF_SIZE) as u32;
        self.port60 = sc;
        self.obf = 1;
        self.last_surface_ns = now_ns;
        true
    }

    pub fn read_port60(&mut self) -> u8 {
        let sc = self.port60;
        self.obf = 0;
        sc
    }

    pub fn has_data(&self) -> bool {
        self.obf != 0
    }

    pub fn has_buffered(&self) -> bool {
        self.head != self.tail
    }

    pub fn read_port61(&mut self) -> u8 {
        self.port61 ^= 0x10;
        self.port61
    }

    pub fn write_port61(&mut self, val: u8) {
        self.port61 = val;
    }

    pub fn write_port60(&mut self, val: u8) {
        if self.awaiting_cmd_param != 0 {
            self.awaiting_cmd_param = 0;
            self.push(0xFA);
            return;
        }
        match val {
            0xED | 0xF0 | 0xF3 => {
                self.awaiting_cmd_param = 1;
                self.push(0xFA);
            }
            0xEE => self.push(0xEE),
            0xF2 => {
                self.push(0xFA);
                self.push(0xAB);
                self.push(0x83);
            }
            0xF4 | 0xF5 | 0xF6 | 0xFE => self.push(0xFA),
            0xFF => {
                self.push(0xFA);
                self.push(0xAA);
            }
            _ => self.push(0xFE),
        }
    }

    pub fn clear(&mut self) {
        self.head = 0;
        self.tail = 0;
        self.port60 = 0;
        self.port61 = 0;
        self.obf = 0;
        self.last_surface_ns = 0;
        self.awaiting_cmd_param = 0;
    }

    pub fn pop_key(&mut self) -> Option<u8> {
        while self.head != self.tail {
            let sc = self.buffer[self.head as usize];
            self.head = (((self.head as usize) + 1) % KBD_BUF_SIZE) as u32;
            if sc & 0x80 == 0 {
                return Some(sc);
            }
        }
        None
    }

    pub fn peek_key(&self) -> Option<u8> {
        let mut i = self.head as usize;
        let tail = self.tail as usize;
        while i != tail {
            let sc = self.buffer[i];
            if sc & 0x80 == 0 {
                return Some(sc);
            }
            i = (i + 1) % KBD_BUF_SIZE;
        }
        None
    }
}
