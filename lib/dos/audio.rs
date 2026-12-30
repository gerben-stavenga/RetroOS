//! Ring-3 DOS audio subsystem backed by a negotiated zero-copy `SharedPages`
//! SPSC PCM ring buffer (`SYS_PCM` op 0 maps the ring once at `DOS_PCM_RING_VA`).
//!
//! Hosts PC Speaker (`sound::speaker::Speaker`), 8237 DMA controller,
//! Sound Blaster 16 + OPL3 (`sound::sb::Sb`, when no physical ISA SB16
//! passthrough is active), and Gravis UltraSound (`sound::gus::Gf1`), mixing
//! at 44.1 kHz stereo 16-bit directly into the shared ring with zero Ring-1
//! traps for audio/DMA ports or sample writes and zero `GuestBytes` for DMA.

use alloc::boxed::Box;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU32, Ordering};

use dos_abi::{
    DOS_MIDI_ROM_VA, DOS_PCM_RING_VA, PCM_RING_DATA_OFF, PCM_RING_FRAMES, PCM_RING_PAGES, SYS_PCM,
};
use crate::{flat_read_u8, flat_read_u16, os_syscall5};

const SAMPLE_RATE: u32 = 44_100;
const RING_DATA_WORD_OFF: usize = PCM_RING_DATA_OFF / 4;
const RING_FRAMES: usize = PCM_RING_FRAMES as usize;
const RING_MASK: usize = RING_FRAMES - 1;
const RING_WORDS: usize = PCM_RING_PAGES * (arch_abi::PAGE_SIZE / 4);
/// Stack scratch buffer for mixing (~5.8 ms per chunk; matches SB `DSP_SCRATCH_BYTES`).
const MIX_CHUNK_FRAMES: usize = 256;
/// Cap how much audio we render in a single tick (~93 ms).
const MAX_TICK_FRAMES: usize = 4096;

const SPEAKER_SCALE_Q16: i32 = 1_454;
const GUS_SCALE_Q16: i32 = 65_536;
const GM_SCALE_Q16: i32 = 15_400;

/// One mix block at SB16 max (16-bit stereo = 4 bytes/frame).
const DSP_SCRATCH_BYTES: usize = MIX_CHUNK_FRAMES * 4;
const DMA_REFILL_GRACE_NS: u64 = 2_000_000;
const PROBE_DELAY_STEPS: u8 = 3;

// =============================================================================
// Virtual 8237 DMA controller (serves Ring-3 SB16 and GUS)
// =============================================================================

#[derive(Clone, Copy, Default)]
struct DmaProg {
    addr: u16,
    count: u16,
    page: u8,
    mode: u8,
}

#[derive(Clone, Copy, Default)]
struct DmaChannel {
    prog: DmaProg,
    masked: bool,
}

const DMA_PAGE_PORT: [(u16, usize); 7] = [
    (0x87, 0), (0x83, 1), (0x81, 2), (0x82, 3),
    (0x8B, 5), (0x89, 6), (0x8A, 7),
];

struct Dma8237 {
    ch: [DmaChannel; 8],
    ff_lo: bool,
    ff_hi: bool,
    count_gen: [u32; 8],
    read_latch: u16,
}

impl Dma8237 {
    const fn new() -> Self {
        Self {
            ch: [DmaChannel {
                prog: DmaProg { addr: 0, count: 0, page: 0, mode: 0 },
                masked: true,
            }; 8],
            ff_lo: false,
            ff_hi: false,
            count_gen: [0; 8],
            read_latch: 0,
        }
    }

    fn owns(port: u16) -> bool {
        matches!(port, 0x00..=0x0F | 0xC0..=0xDF)
            || DMA_PAGE_PORT.iter().any(|&(p, _)| p == port)
    }

    fn io_write(&mut self, port: u16, val: u8) {
        for &(p, chan) in &DMA_PAGE_PORT {
            if p == port {
                self.ch[chan].prog.page = val;
                return;
            }
        }
        if !matches!(port, 0x00..=0x0F | 0xC0..=0xDF) {
            return;
        }
        let hi = port >= 0xC0;
        let reg = if hi { (port - 0xC0) >> 1 } else { port };
        let chan_base = if hi { 4 } else { 0 };
        match reg {
            0x00..=0x07 => {
                let chan = chan_base + (reg >> 1) as usize;
                let is_count = reg & 1 == 1;
                let ff = if hi { &mut self.ff_hi } else { &mut self.ff_lo };
                let flip = *ff;
                *ff = !*ff;
                let p = &mut self.ch[chan].prog;
                let r = if is_count { &mut p.count } else { &mut p.addr };
                if !flip {
                    *r = (*r & 0xFF00) | u16::from(val);
                } else {
                    *r = (*r & 0x00FF) | (u16::from(val) << 8);
                }
                if is_count && flip {
                    self.count_gen[chan] = self.count_gen[chan].wrapping_add(1);
                }
            }
            0x0A => {
                let chan = chan_base + (val & 0x03) as usize;
                self.ch[chan].masked = val & 0x04 != 0;
            }
            0x0B => {
                let chan = chan_base + (val & 0x03) as usize;
                self.ch[chan].prog.mode = val;
            }
            0x0C => {
                if hi { self.ff_hi = false; } else { self.ff_lo = false; }
            }
            0x0D => {
                if hi { self.ff_hi = false; } else { self.ff_lo = false; }
                for c in chan_base..chan_base + 4 {
                    self.ch[c].masked = true;
                }
            }
            0x0E => {
                for c in chan_base..chan_base + 4 {
                    self.ch[c].masked = false;
                }
            }
            0x0F => {
                for i in 0..4 {
                    self.ch[chan_base + i].masked = val & (1 << i) != 0;
                }
            }
            _ => {}
        }
    }

    fn io_read(&mut self, port: u16) -> u8 {
        for &(p, chan) in &DMA_PAGE_PORT {
            if p == port {
                return self.ch[chan].prog.page;
            }
        }
        let hi = port >= 0xC0;
        let reg = if hi { (port - 0xC0) >> 1 } else { port };
        let chan_base = if hi { 4 } else { 0 };
        match reg {
            0x00..=0x07 => {
                let chan = chan_base + (reg >> 1) as usize;
                let is_count = reg & 1 == 1;
                let p = self.ch[chan].prog;
                let v = if is_count { p.count } else { p.addr };
                let ff = if hi { &mut self.ff_hi } else { &mut self.ff_lo };
                let byte = if !*ff { v as u8 } else { (v >> 8) as u8 };
                *ff = !*ff;
                byte
            }
            0x08 => 0x00,
            _ => 0xFF,
        }
    }

    fn chan_gpa_len(&self, ch: usize) -> (u32, u32) {
        let p = &self.ch[ch].prog;
        if ch >= 4 {
            ((u32::from(p.page & 0xFE) << 16) | (u32::from(p.addr) << 1), (u32::from(p.count) + 1) * 2)
        } else {
            ((u32::from(p.page) << 16) | u32::from(p.addr), u32::from(p.count) + 1)
        }
    }
}

// =============================================================================
// Sound Blaster 16 + OPL3 in Ring 3
// =============================================================================

struct SbState {
    blaster: sound::sb::Wiring,
    configured_psp: u16,
    core: Box<sound::sb::Sb>,
    dma_base: u32,
    dma_len: u32,
    dma_channel: usize,
    dma_count_gen: u32,
    mix_pos_q32: u64,
    refill_until: u64,
    refill_phase: u64,
    refill_rate: u32,
    est_frames: u64,
    est_ns: u64,
    est_slope: u64,
    est_cap: u64,
    est_served: u64,
    probe_steps: u8,
    dsp_scratch: [u8; DSP_SCRATCH_BYTES],
}

impl SbState {
    fn new() -> Box<Self> {
        let blaster = sound::sb::Wiring { io_base: 0x220, irq: 7, dma8: 1, dma16: 5 };
        let mut core = sound::sb::new_boxed();
        core.set_wiring(blaster.io_base, blaster.irq, blaster.dma8, blaster.dma16);
        Box::new(Self {
            blaster,
            configured_psp: 0,
            core,
            dma_base: 0,
            dma_len: 0,
            dma_channel: usize::MAX,
            dma_count_gen: 0,
            mix_pos_q32: 0,
            refill_until: 0,
            refill_phase: 0,
            refill_rate: 0,
            est_frames: 0,
            est_ns: 0,
            est_slope: 0,
            est_cap: 0,
            est_served: 0,
            probe_steps: 0,
            dsp_scratch: [0u8; DSP_SCRATCH_BYTES],
        })
    }

    fn ensure_configured(&mut self) {
        let psp = crate::irq::dos_data().current_psp;
        if psp == 0 || self.configured_psp != 0 {
            return;
        }
        self.configured_psp = psp;
        self.core.reset_for_exit();
        self.blaster = sound::sb::Wiring { io_base: 0x220, irq: 7, dma8: 1, dma16: 5 };
        self.dma_base = 0;
        self.dma_len = 0;
        self.dma_channel = usize::MAX;
        self.dma_count_gen = 0;
        self.mix_pos_q32 = 0;
        self.refill_until = 0;
        self.probe_steps = 0;
        self.est_frames = 0;
        self.est_ns = 0;
        self.est_cap = 0;
        self.est_served = 0;

        let mut buf = [0u8; 128];
        if let Some(len) = read_psp_env_var(psp, b"BLASTER=", &mut buf) {
            for tok in buf[..len].split(|&b| b == b' ').filter(|t| !t.is_empty()) {
                let (key, rest) = (tok[0].to_ascii_uppercase(), &tok[1..]);
                let radix = if key == b'A' || key == b'P' { 16 } else { 10 };
                let Some(n) = parse_uint(rest, radix) else { continue };
                match key {
                    b'A' => self.blaster.io_base = n as u16,
                    b'I' => self.blaster.irq = n as u8,
                    b'D' => self.blaster.dma8 = n as u8,
                    b'H' => self.blaster.dma16 = n as u8,
                    _ => {}
                }
            }
        }
        let b = &self.blaster;
        self.core.set_wiring(b.io_base, b.irq, b.dma8, b.dma16);
    }

    fn owns(&self, p: u16) -> bool {
        let b = &self.blaster;
        (p >= b.io_base && p < b.io_base + 0x10) || matches!(p, 0x388..=0x38B)
    }

    fn program(&mut self, dma: &Dma8237, p: u16, val: u8, now: u64) {
        let Some(start) = self.core.port_write(p, val, now) else { return };
        let is16 = start.bits == 16;
        let chan = if is16 { self.blaster.dma16 } else { self.blaster.dma8 } as usize;
        if chan >= dma.ch.len() {
            return;
        }
        let prog = dma.ch[chan].prog;
        let (gpa, len) = dma.chan_gpa_len(chan);
        let same_dma = self.dma_channel == chan
            && self.dma_count_gen == dma.count_gen[chan]
            && self.dma_base == gpa;
        let offset_bytes = if same_dma {
            u32::from(self.core.dma_cursor().1) * if is16 { 2 } else { 1 }
        } else {
            0
        };
        let frame_bytes = u32::from(start.bits / 8) * if start.stereo { 2 } else { 1 };
        self.dma_base = gpa;
        self.dma_len = len;
        self.dma_channel = chan;
        self.dma_count_gen = dma.count_gen[chan];
        self.core.begin(start, len, prog.mode & 0x10 != 0, offset_bytes / frame_bytes.max(1));
        self.take_restart();
        self.probe_steps = if self.core.short_probe_active() {
            PROBE_DELAY_STEPS
        } else {
            0
        };
        if self.probe_steps > 0 {
            crate::exc::start_probe_delay(u32::from(self.probe_steps));
        }
    }

    fn take_restart(&mut self) -> bool {
        if !self.core.take_restart() {
            return false;
        }
        self.mix_pos_q32 = if self.refill_until != 0 && self.refill_rate == self.core.rate() {
            self.refill_phase
        } else {
            0
        };
        self.refill_until = 0;
        self.est_frames = 0;
        self.est_ns = 0;
        self.est_cap = 0;
        self.est_served = 0;
        true
    }

    fn deliver_irqs(&mut self, now_ns: u64, vpic: &mut pc_chipset::vpic::VirtualPic) -> bool {
        let irq = self.blaster.irq;
        let trigger = self.core.take_trigger();
        let timed = self.core.poll_timed_irq(now_ns);
        let probe = self.probe_steps == 0 && self.core.take_probe(now_ns);
        if (trigger || timed || probe) && irq < 16 {
            vpic.raise(irq);
            true
        } else {
            false
        }
    }

    fn mix_limit(&mut self, now: u64, rate: u32, requested: usize) -> usize {
        self.take_restart();
        if self.refill_until != 0 {
            if now < self.refill_until {
                return 0;
            }
            self.refill_until = 0;
        }
        let end = if let Some(b) = self.core.single_boundary() {
            b
        } else if self.core.playing() {
            let next = self.core.next_irq_frames();
            if (self.mix_pos_q32 >> 32) < next {
                next
            } else {
                return requested;
            }
        } else {
            return requested;
        };
        let step = (u64::from(self.core.rate().max(1)) << 32) / u64::from(rate.max(1));
        ((end << 32).saturating_sub(self.mix_pos_q32).div_ceil(step.max(1)) as usize)
            .min(requested)
    }

    fn mix_into(&mut self, rate: u32, block: &mut [(i32, i32)]) {
        let step_q32 = ((u64::from(self.core.rate().max(1))) << 32) / u64::from(rate.max(1));
        let start_q32 = self.mix_pos_q32;
        let step = sound::sb::Step::Mix {
            rate,
            position_q32: start_q32,
            step_q32,
            block,
            physical: false,
        };
        let request = match self.core.advance(step, None).dma {
            Some(sound::dma::Request::Read { offset, bytes, wrap_bytes }) => Some((offset, bytes, wrap_bytes)),
            _ => None,
        };
        if let Some((offset, bytes, wrap_bytes)) = request {
            let Some(scratch) = self.dsp_scratch.get_mut(..bytes) else {
                self.core.advance(
                    sound::sb::Step::Mix {
                        rate,
                        position_q32: start_q32,
                        step_q32,
                        block,
                        physical: false,
                    },
                    Some(sound::dma::Completion::Read { bytes: &[], terminal_count: false }),
                );
                return;
            };
            let ring = wrap_bytes.unwrap_or(1).max(1);
            let mut copied = 0;
            while copied < bytes {
                let pos = (offset + copied) % ring;
                let run = (bytes - copied).min(ring - pos);
                let dst = &mut scratch[copied..copied + run];
                let addr = self.dma_base.saturating_add(pos as u32);
                if addr.saturating_add(run as u32) <= 0x10_0000 {
                    unsafe {
                        core::ptr::copy_nonoverlapping(addr as usize as *const u8, dst.as_mut_ptr(), run);
                    }
                } else {
                    dst.fill(0);
                }
                copied += run;
            }
            self.core.advance(
                sound::sb::Step::Mix {
                    rate,
                    position_q32: start_q32,
                    step_q32,
                    block,
                    physical: false,
                },
                Some(sound::dma::Completion::Read { bytes: scratch, terminal_count: false }),
            );
        }
        if self.core.playing() {
            self.mix_pos_q32 = self.mix_pos_q32
                .wrapping_add(step_q32.wrapping_mul(block.len() as u64));
        }
    }

    fn clock_tick(&mut self, now_ns: u64, vpic: Option<&mut pc_chipset::vpic::VirtualPic>) -> bool {
        let produced = self.mix_pos_q32 >> 32;
        let boundary = self.core.single_boundary();
        let short_probe = self.core.short_probe_active();
        let mut raised = false;
        if self.probe_steps == 0
            && self.core.advance(sound::sb::Step::Clock { now: now_ns, produced }, None).irq
            && let Some(pic) = vpic
            && self.blaster.irq < 16
        {
            pic.raise(self.blaster.irq);
            raised = true;
        }
        if let Some(end) = boundary && !self.core.playing() && !short_probe {
            self.refill_until = now_ns.saturating_add(DMA_REFILL_GRACE_NS);
            self.refill_phase = self.mix_pos_q32.saturating_sub(end << 32);
            self.refill_rate = self.core.rate();
        }
        let frames = self.core.cursor_frames();
        if self.core.playing() {
            let df = frames.wrapping_sub(self.est_frames);
            let dt = now_ns.wrapping_sub(self.est_ns);
            if (1..1 << 40).contains(&dt) && (1..1 << 20).contains(&df) {
                let slope = (((df as u128) << 32) / dt as u128) as u64;
                self.est_slope = if self.est_slope == 0 {
                    slope
                } else {
                    (self.est_slope * 3 + slope) / 4
                };
            }
        }
        if frames < self.est_frames {
            self.est_served = 0;
        }
        self.est_frames = frames;
        self.est_ns = now_ns;
        self.est_cap = produced.min(self.core.next_irq_frames()).max(frames);
        raised
    }

    fn dma_pos_estimate(&mut self, now: u64) -> u64 {
        let dt = now.wrapping_sub(self.est_ns);
        let adv = if dt < 1 << 40 {
            ((dt as u128 * self.est_slope as u128) >> 32) as u64
        } else {
            0
        };
        let mut pos = self.est_frames.saturating_add(adv).min(self.est_cap);
        if self.est_served > pos && self.est_served >= self.est_frames {
            pos = self.est_served;
        }
        self.est_served = pos;
        pos
    }

    fn dma_read(&mut self, now: u64, dma: &mut Dma8237, port: u16) -> u8 {
        let (is_cnt, chan, hi_ctrl) = if port <= 0x07 {
            (port & 1 == 1, (port >> 1) as usize, false)
        } else if (0xC0..=0xCF).contains(&port) {
            let r = (port - 0xC0) >> 1;
            (r & 1 == 1, 4 + (r >> 1) as usize, true)
        } else if port == 0x08 || port == 0xD0 {
            return self.core.take_tc_status(port == 0xD0);
        } else {
            return dma.io_read(port);
        };
        let is_active = chan == self.blaster.dma8 as usize || chan == self.blaster.dma16 as usize;
        if is_cnt && is_active {
            self.core.mark_block_serviced();
        }
        let ff = if hi_ctrl { &mut dma.ff_hi } else { &mut dma.ff_lo };
        let low = !*ff;
        *ff = !*ff;
        if self.core.playing() && is_active {
            if low {
                let pos = self.dma_pos_estimate(now);
                let (count, consumed) = self.core.dma_cursor_at(pos);
                dma.read_latch = if is_cnt {
                    count
                } else {
                    dma.ch[chan].prog.addr.wrapping_add(consumed)
                };
            }
            let v = dma.read_latch;
            return if low { v as u8 } else { (v >> 8) as u8 };
        }
        let p = dma.ch[chan].prog;
        if is_active
            && self.dma_channel == chan
            && self.dma_count_gen == dma.count_gen[chan]
            && p.mode & 0x10 != 0
            && self.core.dma_progress().0 != 0
        {
            let (count, consumed) = self.core.dma_cursor();
            let value = if is_cnt { count } else { p.addr.wrapping_add(consumed) };
            return if low { value as u8 } else { (value >> 8) as u8 };
        }
        let v = if is_active && self.core.at_terminal_count() {
            if is_cnt { 0xFFFF } else { p.addr.wrapping_add(p.count).wrapping_add(1) }
        } else if is_cnt {
            p.count
        } else {
            p.addr
        };
        if low { v as u8 } else { (v >> 8) as u8 }
    }
}

// =============================================================================
// Gravis UltraSound (GF1) in Ring 3
// =============================================================================

struct GusState {
    base: u16,
    irq: u8,
    dma_ch: u8,
    present: bool,
    configured_psp: u16,
    card: sound::gus::Gf1,
}

impl GusState {
    fn new() -> Self {
        Self {
            base: 0x240,
            irq: 5,
            dma_ch: 3,
            present: false,
            configured_psp: 0,
            card: sound::gus::Gf1::new(0x240),
        }
    }

    fn ensure_configured(&mut self) {
        let psp = crate::irq::dos_data().current_psp;
        if psp == 0 || self.present || self.configured_psp == psp {
            return;
        }
        self.configured_psp = psp;
        self.card.power_off();
        self.present = false;
        self.base = 0x240;
        self.irq = 5;
        self.dma_ch = 3;

        let mut buf = [0u8; 128];
        if let Some(len) = read_psp_env_var(psp, b"ULTRASND=", &mut buf) {
            self.parse_ultrasnd(&buf[..len]);
        }
    }

    fn parse_ultrasnd(&mut self, val: &[u8]) {
        self.present = true;
        let mut it = val.split(|&b| b == b',');
        if let Some(n) = it.next().and_then(|t| parse_uint(t, 16)) {
            self.base = n as u16;
        }
        if let Some(n) = it.next().and_then(|t| parse_uint(t, 10)) {
            self.dma_ch = n as u8;
        }
        let _ = it.next(); // record DMA channel
        if let Some(n) = it.next().and_then(|t| parse_uint(t, 10)) {
            self.irq = n as u8;
        }
        self.card.set_base(self.base);
    }

    fn owns(&self, port: u16) -> bool {
        self.present && self.card.owns(port)
    }

    fn service_dma(&mut self, dma: &Dma8237) {
        let ch = self.dma_ch as usize;
        let Some(request) = self.card.advance(0, None) else { return };
        if ch >= 8 {
            return;
        }
        let (gpa, len) = dma.chan_gpa_len(ch);
        if gpa == 0 || gpa >= 0x10_0000 {
            return;
        }
        let max_len = (0x10_0000 - gpa) as usize;
        let transfer_len = (len as usize).min(max_len);
        match request {
            sound::dma::Request::Read { bytes, .. } => {
                let n = bytes.min(transfer_len);
                let slice = unsafe { core::slice::from_raw_parts(gpa as usize as *const u8, n) };
                let _ = self.card.advance(0, Some(sound::dma::Completion::Read {
                    bytes: slice,
                    terminal_count: n == len as usize,
                }));
            }
            sound::dma::Request::Write { bytes } => {
                let n = bytes.len().min(transfer_len);
                unsafe {
                    core::ptr::copy_nonoverlapping(bytes.as_ptr(), gpa as usize as *mut u8, n);
                }
                let _ = self.card.advance(0, Some(sound::dma::Completion::Write {
                    bytes: n,
                    terminal_count: n == len as usize,
                }));
            }
        }
    }
}

fn read_psp_env_var(psp: u16, prefix: &[u8], out: &mut [u8]) -> Option<usize> {
    let env_seg = unsafe { flat_read_u16(((psp as u32) << 4) + 0x2C) };
    if env_seg == 0 {
        return None;
    }
    // DPMI 4.1 converts PSP[0x2C] from a real-mode paragraph segment to an LDT
    // selector (TI=1). Decode the descriptor base when DPMI is active.
    let mut cursor = if crate::irq::dos_data().dpmi_active != 0 && (env_seg & 4) != 0 {
        let desc = crate::ldt_read_sel(env_seg)?;
        let base = (((desc >> 16) & 0xFF_FFFF) | (((desc >> 56) & 0xFF) << 24)) as u32;
        if base == 0 {
            return None;
        }
        base
    } else {
        (env_seg as u32) << 4
    };
    let limit = cursor.saturating_add(32768);
    let mut line = [0u8; 160];
    while cursor < limit {
        let first = unsafe { flat_read_u8(cursor) };
        if first == 0 {
            break;
        }
        let mut len = 0usize;
        while cursor < limit {
            let b = unsafe { flat_read_u8(cursor) };
            cursor += 1;
            if b == 0 {
                break;
            }
            if len < line.len() {
                line[len] = b;
                len += 1;
            }
        }
        if len > prefix.len() && eq_ascii_ci(&line[..prefix.len()], prefix) {
            let val_len = (len - prefix.len()).min(out.len());
            out[..val_len].copy_from_slice(&line[prefix.len()..prefix.len() + val_len]);
            return Some(val_len);
        }
    }
    None
}

fn eq_ascii_ci(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    for i in 0..a.len() {
        if a[i].to_ascii_uppercase() != b[i].to_ascii_uppercase() {
            return false;
        }
    }
    true
}

fn parse_uint(s: &[u8], radix: u32) -> Option<u32> {
    let mut val = 0u32;
    let mut any = false;
    for &b in s {
        let d = match b {
            b'0'..=b'9' => u32::from(b - b'0'),
            b'a'..=b'f' if radix == 16 => u32::from(b - b'a') + 10,
            b'A'..=b'F' if radix == 16 => u32::from(b - b'A') + 10,
            b' ' | b'\t' if !any => continue,
            _ => break,
        };
        if d >= radix {
            break;
        }
        val = val.wrapping_mul(radix).wrapping_add(d);
        any = true;
    }
    any.then_some(val)
}

// =============================================================================
// MPU-401 / General MIDI Synth in Ring 3 (RO-mapped boot GM ROM bank)
// =============================================================================

struct MpuState {
    present: bool,
    base: u16,
    configured_psp: u16,
    card: sound::mpu401::Mpu401,
    mt32: Box<sound::mt32::Mt32Filter>,
    synth: Option<Box<sound::midi::Synth>>,
    bank: Option<&'static sound::midi::Bank>,
    rom_mapped: bool,
}

impl MpuState {
    fn new() -> Self {
        Self {
            present: false,
            base: 0x330,
            configured_psp: 0,
            card: sound::mpu401::Mpu401::new(0x330),
            mt32: Box::new(sound::mt32::Mt32Filter::new()),
            synth: None,
            bank: None,
            rom_mapped: false,
        }
    }

    fn ensure_configured(&mut self) {
        let psp = crate::irq::dos_data().current_psp;
        if psp == 0 || self.configured_psp != 0 {
            return;
        }
        self.configured_psp = psp;
        self.card.reset();
        self.synth = None;
        self.mt32.reset();
        self.present = false;
        self.base = 0x330;

        let mut buf = [0u8; 128];
        if let Some(len) = read_psp_env_var(psp, b"BLASTER=", &mut buf) {
            for tok in buf[..len].split(|&b| b == b' ').filter(|t| !t.is_empty()) {
                if tok[0].eq_ignore_ascii_case(&b'P')
                    && let Some(n) = parse_uint(&tok[1..], 16)
                {
                    self.base = n as u16;
                    self.card.set_base(self.base);
                    self.present = true;
                }
            }
        }
    }

    fn owns(&self, port: u16) -> bool {
        self.present && self.card.owns(port)
    }

    fn ensure_synth(&mut self) {
        if self.synth.is_some() || !self.card.in_uart() {
            return;
        }
        if self.bank.is_none() && !self.rom_mapped {
            self.rom_mapped = true;
            let len = os_syscall5(SYS_PCM, 2, DOS_MIDI_ROM_VA, 0, 0, 0);
            if len > 0 {
                // Safety: `SYS_PCM` op 2 mapped `len` RO bytes at `DOS_MIDI_ROM_VA` for process lifetime.
                let rom = unsafe {
                    core::slice::from_raw_parts(DOS_MIDI_ROM_VA as usize as *const u8, len as usize)
                };
                if let Some(bank) = sound::midi::Bank::from_rom(rom) {
                    self.bank = Some(Box::leak(Box::new(bank)));
                }
            }
        }
        if let Some(bank) = self.bank {
            let mut s = sound::midi::Synth::new_boxed(bank);
            s.init();
            self.synth = Some(s);
        }
    }

    fn drain_bytes(&mut self, arrival_frame: u64) {
        if !self.present {
            return;
        }
        self.ensure_synth();
        while let Some(b) = self.card.take() {
            if let Some(s) = self.synth.as_mut() {
                for &out in self.mt32.push(b) {
                    s.write_at(arrival_frame, out);
                }
            }
        }
    }

    fn mix_into(&mut self, rate: u32, base_frame: u64, block: &mut [(i32, i32)]) {
        if let Some(s) = self.synth.as_mut() {
            s.mix_into(rate, base_frame, (GM_SCALE_Q16, GM_SCALE_Q16), block);
        }
    }
}

// =============================================================================
// Unified Ring-3 Audio State & Mixer
// =============================================================================

struct AudioState {
    pcm_handle: u32,
    last_ns: u64,
    frac_ns: u64,
    mix_frame: u64,
    spk_enabled: bool,
    spk: sound::speaker::Speaker,
    dma: Dma8237,
    sb: Option<Box<SbState>>,
    gus: Option<GusState>,
    mpu: Option<MpuState>,
}

struct AudioCell(UnsafeCell<AudioState>);
unsafe impl Sync for AudioCell {}

static AUDIO: AudioCell = AudioCell(UnsafeCell::new(AudioState {
    pcm_handle: 0,
    last_ns: 0,
    frac_ns: 0,
    mix_frame: 0,
    spk_enabled: false,
    spk: sound::speaker::Speaker::new(),
    dma: Dma8237::new(),
    sb: None,
    gus: None,
    mpu: None,
}));

#[inline]
fn state_mut() -> &'static mut AudioState {
    unsafe { &mut *AUDIO.0.get() }
}

#[inline]
fn native_sb_active() -> bool {
    unsafe { core::ptr::read_volatile(&crate::irq::dos_runtime().native_sb) != 0 }
}

impl AudioState {
    fn gus_mut(&mut self) -> &mut GusState {
        let g = self.gus.get_or_insert_with(GusState::new);
        g.ensure_configured();
        g
    }

    fn sb_mut(&mut self) -> &mut SbState {
        let s = self.sb.get_or_insert_with(SbState::new);
        s.ensure_configured();
        s
    }

    fn mpu_mut(&mut self) -> &mut MpuState {
        let m = self.mpu.get_or_insert_with(MpuState::new);
        m.ensure_configured();
        m
    }

    fn ensure_ring(&mut self) -> Option<&'static [AtomicU32]> {
        if self.pcm_handle == 0 {
            let rc = os_syscall5(SYS_PCM, 0, SAMPLE_RATE, DOS_PCM_RING_VA, 0, 0);
            if rc <= 0 {
                return None;
            }
            self.pcm_handle = rc as u32;
        }
        // Safety: `SYS_PCM` op 0 mapped `PCM_RING_PAGES` RW pages at `DOS_PCM_RING_VA`.
        Some(unsafe {
            core::slice::from_raw_parts(DOS_PCM_RING_VA as usize as *const AtomicU32, RING_WORDS)
        })
    }

    fn is_active(&self, now_ns: u64) -> bool {
        self.spk_enabled
            || self.gus.as_ref().is_some_and(|g| g.present && g.card.mixing())
            || (!native_sb_active()
                && (self.sb.as_ref().is_some_and(|s| s.core.playing() || s.core.fm_audible(now_ns))
                    || self.mpu.as_ref().is_some_and(|m| m.present && m.card.in_uart())))
    }

    fn pump(&mut self, now_ns: u64, mut vpic: Option<&mut pc_chipset::vpic::VirtualPic>) {
        if self.last_ns == 0 {
            self.last_ns = now_ns;
            return;
        }
        if now_ns <= self.last_ns {
            return;
        }
        let elapsed = now_ns - self.last_ns;
        self.last_ns = now_ns;

        if let Some(gus) = self.gus.as_mut() {
            if gus.present && elapsed > 0 {
                let _ = gus.card.advance(elapsed, None);
                if (gus.card.take_irq() || gus.card.wants_service())
                    && let Some(pic) = vpic.as_deref_mut()
                    && gus.irq < 16
                {
                    pic.raise(gus.irq);
                }
            }
        }

        let sb_emulated = !native_sb_active();
        if sb_emulated
            && let Some(sb) = self.sb.as_mut()
            && let Some(pic) = vpic.as_deref_mut()
        {
            sb.deliver_irqs(now_ns, pic);
        }
        if sb_emulated && let Some(mpu) = self.mpu.as_mut() {
            mpu.drain_bytes(self.mix_frame);
        }

        if !self.is_active(now_ns) {
            self.frac_ns = 0;
            return;
        }
        let total_num = elapsed.saturating_mul(u64::from(SAMPLE_RATE)) + self.frac_ns;
        let frames = (total_num / 1_000_000_000) as usize;
        self.frac_ns = total_num % 1_000_000_000;
        let requested = frames.min(MAX_TICK_FRAMES);
        if requested == 0 {
            return;
        }
        let Some(words) = self.ensure_ring() else {
            return;
        };
        let r = words[1].load(Ordering::Acquire);
        let mut w = words[0].load(Ordering::Relaxed);
        let used = (w.wrapping_sub(r) as usize).min(RING_FRAMES);
        let free = RING_FRAMES.saturating_sub(used);
        let mut remaining = requested.min(free);
        if remaining == 0 {
            return;
        }
        let mut mix = [(0i32, 0i32); MIX_CHUNK_FRAMES];
        let mut yield_for_sb_irq = false;
        while remaining > 0 {
            let mut n = remaining.min(MIX_CHUNK_FRAMES);
            if sb_emulated && let Some(sb) = self.sb.as_mut() {
                let lim = sb.mix_limit(now_ns, SAMPLE_RATE, n);
                if lim == 0 {
                    yield_for_sb_irq = true;
                    break;
                }
                n = lim;
            }
            for slot in &mut mix[..n] {
                *slot = (0, 0);
            }
            if self.spk_enabled {
                self.spk.mix_into(SAMPLE_RATE, (SPEAKER_SCALE_Q16, SPEAKER_SCALE_Q16), &mut mix[..n]);
            }
            let mut sb_irq_raised = false;
            if sb_emulated && let Some(sb) = self.sb.as_mut() {
                sb.mix_into(SAMPLE_RATE, &mut mix[..n]);
                sb_irq_raised = sb.clock_tick(now_ns, vpic.as_deref_mut());
            }
            if let Some(gus) = self.gus.as_mut() {
                if gus.present {
                    gus.card.mix_into(SAMPLE_RATE, (GUS_SCALE_Q16, GUS_SCALE_Q16), &mut mix[..n]);
                }
            }
            if sb_emulated && let Some(mpu) = self.mpu.as_mut() {
                mpu.mix_into(SAMPLE_RATE, self.mix_frame, &mut mix[..n]);
            }
            self.mix_frame = self.mix_frame.wrapping_add(n as u64);
            for &(l, r_s) in &mix[..n] {
                let li = l.clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16 as u16;
                let ri = r_s.clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16 as u16;
                let packed = u32::from(li) | (u32::from(ri) << 16);
                words[RING_DATA_WORD_OFF + ((w as usize) & RING_MASK)]
                    .store(packed, Ordering::Relaxed);
                w = w.wrapping_add(1);
            }
            remaining -= n;
            if sb_irq_raised {
                yield_for_sb_irq = true;
                break;
            }
        }
        words[0].store(w, Ordering::Release);
        if yield_for_sb_irq && remaining > 0 {
            let unmixed_ns = ((remaining as u64) * 1_000_000_000) / u64::from(SAMPLE_RATE);
            self.last_ns = self.last_ns.saturating_sub(unmixed_ns);
        }
    }
}

pub(crate) fn set_speaker_divisor(divisor: u16, now_ns: u64) {
    let st = state_mut();
    st.pump(now_ns, None);
    st.spk.set_divisor(divisor);
}

pub(crate) fn set_speaker_port61(val: u8, now_ns: u64) {
    let st = state_mut();
    st.pump(now_ns, None);
    st.spk_enabled = (val & 3) == 3;
    st.spk.set_port61(val);
}

pub(crate) fn clear_probe_delay() -> bool {
    let st = state_mut();
    let Some(sb) = st.sb.as_mut() else { return false };
    sb.probe_steps = 0;
    let now_ns = crate::burst::dos_chipset_now_ns();
    let chipset = crate::irq::chipset_mut(now_ns);
    sb.deliver_irqs(now_ns, &mut chipset.vpic)
}

/// If the emulated MPU-401 is active, in UART mode, and has no command ACK
/// pending, return its base port (`0x330` etc.) so Ring-3 burst execution can
/// batch status polls (`base+1` → `0x80`) and data writes (`base`).
pub(crate) fn mpu_uart_base() -> Option<u16> {
    if native_sb_active() {
        return None;
    }
    let st = state_mut();
    let mpu = st.mpu.as_ref()?;
    (mpu.present && mpu.card.in_uart() && !mpu.card.ack_pending()).then_some(mpu.base)
}

/// Push a single UART data byte into the emulated MPU-401 during a Ring-3 burst.
#[inline(always)]
pub(crate) fn mpu_uart_write(val: u8) {
    let st = state_mut();
    if let Some(mpu) = st.mpu.as_mut() {
        let base = mpu.base;
        mpu.card.port_out(base, val);
    }
}

/// If the emulated GUS is present, return its base I/O port (`0x240` etc.) so
/// Ring-3 burst execution can coalesce GUS DRAM uploads and register loops.
#[inline(always)]
pub(crate) fn gus_burst_base() -> Option<u16> {
    let st = state_mut();
    let gus = st.gus.as_ref()?;
    if gus.present { Some(gus.base) } else { None }
}

/// Handle a GUS port write inside a Ring-3 burst. Returns `Ok(true)` if
/// handled without raising an IRQ, `Ok(false)` if not a GUS burst port, or
/// `Err(())` if an IRQ was raised and the burst should yield immediately.
#[inline(always)]
pub(crate) fn gus_burst_out(
    port: u16,
    val: u16,
    word: bool,
    vpic: &mut pc_chipset::vpic::VirtualPic,
) -> Result<bool, ()> {
    let st = state_mut();
    let Some(gus) = st.gus.as_mut() else { return Ok(false) };
    if !gus.present || !gus.owns(port) || (word && !gus.owns(port.wrapping_add(1))) {
        return Ok(false);
    }
    let lo = val as u8;
    gus.card.port_out(port, lo);
    if port == gus.base.wrapping_add(0x0B)
        && let Some(irq) = gus.card.programmed_irq()
        && irq != gus.irq
    {
        gus.irq = irq;
    }
    if word {
        let hi = (val >> 8) as u8;
        let p1 = port.wrapping_add(1);
        gus.card.port_out(p1, hi);
        if p1 == gus.base.wrapping_add(0x0B)
            && let Some(irq) = gus.card.programmed_irq()
            && irq != gus.irq
        {
            gus.irq = irq;
        }
    }
    gus.service_dma(&st.dma);
    if gus.card.take_irq() && gus.irq < 16 {
        vpic.raise(gus.irq);
        return Err(());
    }
    Ok(true)
}

/// Handle a GUS port read inside a Ring-3 burst.
#[inline(always)]
pub(crate) fn gus_burst_in(port: u16, word: bool) -> Option<u32> {
    let st = state_mut();
    let gus = st.gus.as_mut()?;
    if !gus.present || !gus.owns(port) {
        return None;
    }
    let lo = u32::from(gus.card.port_in(port));
    if !word {
        return Some(lo);
    }
    let p1 = port.wrapping_add(1);
    if !gus.owns(p1) {
        return None;
    }
    Some(lo | (u32::from(gus.card.port_in(p1)) << 8))
}

pub(crate) fn port_in(port: u16, now_ns: u64) -> Option<u8> {
    let st = state_mut();
    let gus = st.gus_mut();
    if gus.owns(port) {
        return Some(gus.card.port_in(port));
    }
    if !native_sb_active() {
        if Dma8237::owns(port) {
            let _ = st.sb_mut();
            let sb = st.sb.as_mut().unwrap();
            return Some(sb.dma_read(now_ns, &mut st.dma, port));
        }
        let sb = st.sb_mut();
        if sb.owns(port) {
            return Some(sb.core.port_read(port));
        }
        let mpu = st.mpu_mut();
        if mpu.owns(port) {
            return Some(mpu.card.port_in(port));
        }
    }
    None
}

/// Handle a Ring-3 audio/DMA port write. Returns `Some(irq_raised)` if owned by
/// a Ring-3 audio device, or `None` to fall through to chipset/kernel.
pub(crate) fn port_out(
    port: u16,
    val: u8,
    now_ns: u64,
    vpic: &mut pc_chipset::vpic::VirtualPic,
) -> Option<bool> {
    let st = state_mut();
    if Dma8237::owns(port) {
        st.dma.io_write(port, val);
        return if native_sb_active() { None } else { Some(false) };
    }
    let _ = st.gus_mut();
    let gus = st.gus.as_mut().unwrap();
    if gus.owns(port) {
        gus.card.port_out(port, val);
        if port == gus.base.wrapping_add(0x0B)
            && let Some(irq) = gus.card.programmed_irq()
            && irq != gus.irq
        {
            gus.irq = irq;
        }
        gus.service_dma(&st.dma);
        let raised = if gus.card.take_irq() && gus.irq < 16 {
            vpic.raise(gus.irq);
            true
        } else {
            false
        };
        return Some(raised);
    }
    if !native_sb_active() {
        let _ = st.sb_mut();
        let sb = st.sb.as_mut().unwrap();
        if sb.owns(port) {
            sb.program(&st.dma, port, val, now_ns);
            let raised = sb.deliver_irqs(now_ns, vpic);
            return Some(raised);
        }
        let mpu = st.mpu_mut();
        if mpu.owns(port) {
            mpu.card.port_out(port, val);
            return Some(false);
        }
    }
    None
}

pub(crate) fn tick(now_ns: u64, vpic: &mut pc_chipset::vpic::VirtualPic) {
    state_mut().pump(now_ns, Some(vpic));
}

/// Earliest timer deadline (ns) needed by Sound Blaster DMA IRQs, GUS timers,
/// or smooth PCM ring pumping while any Ring-3 audio device is active.
pub(crate) fn next_deadline_ns(now_ns: u64) -> u64 {
    let st = state_mut();
    if !st.is_active(now_ns) {
        return u64::MAX;
    }
    let mut dl = now_ns.saturating_add(5_000_000);
    if !native_sb_active()
        && let Some(sb) = st.sb.as_ref()
        && sb.core.playing()
    {
        let rem = sb.core.next_irq_frames().saturating_sub(sb.core.cursor_frames());
        let rate = sb.core.rate().max(1) as u64;
        let dt_ns = ((u128::from(rem) * 1_000_000_000) / u128::from(rate)) as u64;
        dl = dl.min(now_ns.saturating_add(dt_ns.max(250_000)));
    }
    if let Some(gus) = st.gus.as_ref()
        && gus.present
    {
        dl = dl.min(now_ns.saturating_add(2_000_000));
    }
    dl
}
