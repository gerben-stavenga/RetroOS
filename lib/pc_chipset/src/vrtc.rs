//! Virtual MC146818 RTC (shared `#[repr(C)]` layout between `DOS.DLL` and kernel).

const NANOS_PER_SECOND: u64 = 1_000_000_000;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct VirtualRtc {
    last_host_ns: u64,
    frac_accum: u64,
    reg_a: u8,
    reg_b: u8,
    reg_c: u8,
    _pad: [u8; 5],
}

impl VirtualRtc {
    pub const fn new_at(now_ns: u64) -> Self {
        Self {
            last_host_ns: now_ns,
            frac_accum: 0,
            reg_a: 0x26,
            reg_b: 0x02,
            reg_c: 0,
            _pad: [0; 5],
        }
    }

    pub fn owns(idx: u8) -> bool {
        matches!(idx, 0x0A..=0x0C)
    }

    pub fn read(&mut self, idx: u8) -> u8 {
        match idx {
            0x0A => self.reg_a,
            0x0B => self.reg_b,
            0x0C => {
                let v = self.reg_c;
                self.reg_c = 0;
                v
            }
            _ => 0xFF,
        }
    }

    pub fn write(&mut self, now_ns: u64, idx: u8, val: u8) {
        match idx {
            0x0A => self.reg_a = val & 0x7F,
            0x0B => {
                let was_pie = self.reg_b & 0x40 != 0;
                self.reg_b = val;
                let now_pie = self.reg_b & 0x40 != 0;
                if now_pie && !was_pie {
                    self.last_host_ns = now_ns;
                    self.frac_accum = 0;
                }
            }
            0x0C => {}
            _ => {}
        }
    }

    fn rate_hz(&self) -> u64 {
        let rs = (self.reg_a & 0x0F) as u32;
        if rs == 0 {
            0
        } else {
            32768u64 >> (rs.max(3) - 1)
        }
    }

    pub fn irq_deadline_ns(&self) -> Option<u64> {
        let hz = self.rate_hz();
        (self.reg_b & 0x40 != 0 && hz != 0).then(|| {
            self.last_host_ns.saturating_add(
                NANOS_PER_SECOND.saturating_sub(self.frac_accum).div_ceil(hz),
            )
        })
    }

    pub fn take_pending_irqs(&mut self, now: u64) -> u32 {
        if self.reg_b & 0x40 == 0 {
            return 0;
        }
        let hz = self.rate_hz();
        if hz == 0 {
            return 0;
        }
        let delta = now.saturating_sub(self.last_host_ns);
        if delta == 0 {
            return 0;
        }
        self.last_host_ns = now;
        let total = self.frac_accum.saturating_add(delta.saturating_mul(hz));
        let count = total / NANOS_PER_SECOND;
        self.frac_accum = total % NANOS_PER_SECOND;
        if count > 0 {
            self.reg_c |= 0xC0;
        }
        count as u32
    }
}
