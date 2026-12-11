//! Virtual 8253 PIT (shared `#[repr(C)]` layout between `DOS.DLL` and kernel).

const PIT_INPUT_HZ: u64 = 1_193_182;
const NANOS_PER_SECOND: u64 = 1_000_000_000;

#[repr(C)]
#[derive(Clone, Copy)]
struct VirtualPitChannel {
    start_cycle: u64,
    next_irq_cycle: u64,
    reload: u16,
    latched: u16,
    stopped_count: u16,
    rw_mode: u8,
    mode: u8,
    write_lsb: u8,
    has_write_lsb: u8,
    read_lsb_next: u8,
    has_latched: u8,
    latch_lsb_next: u8,
    enabled: u8,
}

impl VirtualPitChannel {
    const fn new() -> Self {
        Self {
            start_cycle: 0,
            next_irq_cycle: 65_536,
            reload: 0,
            latched: 0,
            stopped_count: 0,
            rw_mode: 3,
            mode: 3,
            write_lsb: 0,
            has_write_lsb: 0,
            read_lsb_next: 1,
            has_latched: 0,
            latch_lsb_next: 1,
            enabled: 1,
        }
    }

    #[inline]
    fn divisor(&self) -> u64 {
        match self.reload {
            0 => 65_536,
            v => v as u64,
        }
    }

    #[inline]
    fn current_count(&self, now: u64) -> u16 {
        if self.enabled == 0 {
            return self.stopped_count;
        }
        let div = self.divisor();
        let elapsed = now.saturating_sub(self.start_cycle);
        let raw = match self.mode {
            2 => {
                let pos = elapsed % div;
                let remaining = div - pos;
                if remaining == div { div } else { remaining }
            }
            3 => {
                let pos = elapsed % div;
                let high = div.div_ceil(2);
                let half_pos = if pos < high { pos } else { pos - high };
                (div & !1).saturating_sub(half_pos * 2)
            }
            _ => div.wrapping_sub(elapsed) & 0xffff,
        };
        raw as u16
    }

    fn latch_count(&mut self, now: u64) {
        self.latched = self.current_count(now);
        self.has_latched = 1;
        self.latch_lsb_next = 1;
    }

    fn read_byte(&mut self, now: u64) -> u8 {
        if self.has_latched != 0 {
            let latched = self.latched;
            return if self.latch_lsb_next != 0 {
                self.latch_lsb_next = 0;
                latched as u8
            } else {
                self.has_latched = 0;
                self.latch_lsb_next = 1;
                (latched >> 8) as u8
            };
        }

        let count = self.current_count(now);
        match self.rw_mode {
            1 => count as u8,
            2 => (count >> 8) as u8,
            _ => {
                let byte = if self.read_lsb_next != 0 {
                    count as u8
                } else {
                    (count >> 8) as u8
                };
                self.read_lsb_next ^= 1;
                byte
            }
        }
    }

    fn load_count(&mut self, raw: u16, now: u64) {
        self.reload = raw;
        self.has_write_lsb = 0;
        self.read_lsb_next = 1;
        self.has_latched = 0;
        self.latch_lsb_next = 1;
        self.start_cycle = now;
        self.enabled = 1;
        let div = self.divisor();
        self.next_irq_cycle = now.saturating_add(div);
    }

    fn write_byte(&mut self, val: u8, now: u64) {
        match self.rw_mode {
            1 => self.load_count(val as u16, now),
            2 => self.load_count((val as u16) << 8, now),
            _ => {
                if self.has_write_lsb != 0 {
                    self.has_write_lsb = 0;
                    self.load_count(((val as u16) << 8) | self.write_lsb as u16, now);
                } else {
                    self.write_lsb = val;
                    self.has_write_lsb = 1;
                }
            }
        }
    }

    fn set_command(&mut self, rw_mode: u8, mode: u8, now: u64) {
        self.stopped_count = self.current_count(now);
        self.rw_mode = rw_mode;
        self.mode = match mode {
            6 => 2,
            7 => 3,
            v => v & 0x07,
        };
        self.has_write_lsb = 0;
        self.read_lsb_next = 1;
        self.has_latched = 0;
        self.enabled = 0;
        self.next_irq_cycle = u64::MAX;
    }

    fn output(&self, now: u64) -> bool {
        if self.enabled == 0 {
            return true;
        }
        let div = self.divisor();
        let elapsed = now.saturating_sub(self.start_cycle);
        match self.mode {
            2 => elapsed % div != div - 1,
            3 => elapsed % div < div.div_ceil(2),
            _ => elapsed >= div,
        }
    }

    fn take_irqs(&mut self, now: u64) -> u32 {
        if self.enabled == 0 {
            return 0;
        }
        let div = self.divisor();
        let mut count = 0u32;
        match self.mode {
            2 | 3 => {
                while now >= self.next_irq_cycle {
                    count = count.saturating_add(1);
                    self.next_irq_cycle = self.next_irq_cycle.saturating_add(div);
                }
            }
            _ => {
                if self.next_irq_cycle != u64::MAX && now >= self.next_irq_cycle {
                    count = 1;
                    self.next_irq_cycle = u64::MAX;
                }
            }
        }
        count
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct VirtualPit {
    last_host_ns: u64,
    frac_accum: u64,
    input_cycles: u64,
    ch0: VirtualPitChannel,
    ch2: VirtualPitChannel,
}

impl VirtualPit {
    pub const fn new_at(now_ns: u64) -> Self {
        Self {
            last_host_ns: now_ns,
            frac_accum: 0,
            input_cycles: 0,
            ch0: VirtualPitChannel::new(),
            ch2: VirtualPitChannel::new(),
        }
    }

    fn chan(&mut self, channel: u8) -> Option<&mut VirtualPitChannel> {
        match channel {
            0 => Some(&mut self.ch0),
            2 => Some(&mut self.ch2),
            _ => None,
        }
    }

    pub fn sync_at(&mut self, now: u64) {
        let delta_ns = now.saturating_sub(self.last_host_ns);
        if delta_ns == 0 {
            return;
        }
        self.last_host_ns = now;
        let total = self.frac_accum.saturating_add(delta_ns.saturating_mul(PIT_INPUT_HZ));
        self.input_cycles = self.input_cycles.saturating_add(total / NANOS_PER_SECOND);
        self.frac_accum = total % NANOS_PER_SECOND;
    }

    pub fn read_counter(&mut self, channel: u8) -> u8 {
        let now = self.input_cycles;
        self.chan(channel).map_or(0, |c| c.read_byte(now))
    }

    pub fn write_counter(&mut self, channel: u8, val: u8) {
        let now = self.input_cycles;
        if let Some(c) = self.chan(channel) {
            c.write_byte(val, now);
        }
    }

    pub fn write_command(&mut self, val: u8) {
        let now = self.input_cycles;
        let channel = (val >> 6) & 0x03;
        let rw_mode = (val >> 4) & 0x03;
        let Some(c) = self.chan(channel) else { return };
        if rw_mode == 0 {
            c.latch_count(now);
            return;
        }
        c.set_command(rw_mode, (val >> 1) & 0x07, now);
    }

    pub fn ch2_reload(&self) -> u16 {
        self.ch2.reload
    }

    pub fn ch2_output(&self) -> bool {
        self.ch2.output(self.input_cycles)
    }

    pub fn take_pending_irqs(&mut self, now_ns: u64) -> u32 {
        self.sync_at(now_ns);
        self.ch0.take_irqs(self.input_cycles)
    }

    pub fn irq_deadline_ns(&self) -> u64 {
        if self.ch0.enabled == 0 || self.ch0.next_irq_cycle == u64::MAX {
            return u64::MAX;
        }
        let cycles = self.ch0.next_irq_cycle.saturating_sub(self.input_cycles);
        let ns = cycles
            .saturating_mul(NANOS_PER_SECOND)
            .saturating_sub(self.frac_accum)
            .div_ceil(PIT_INPUT_HZ);
        self.last_host_ns.saturating_add(ns)
    }

    pub fn debug_state(&self) -> (bool, u8, u16, u64, u64) {
        (
            self.ch0.enabled != 0,
            self.ch0.mode,
            self.ch0.reload,
            self.input_cycles,
            self.ch0.next_irq_cycle,
        )
    }
}
