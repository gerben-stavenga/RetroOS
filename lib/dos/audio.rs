//! Ring-3 DOS audio subsystem backed by a negotiated zero-copy `SharedPages`
//! SPSC PCM ring buffer (`SYS_PCM` op 0 maps the ring once at `DOS_PCM_RING_VA`).
//!
//! Hosts PC Speaker (`sound::speaker::Speaker`), 8237 DMA shadow, and Gravis
//! UltraSound (`sound::gus::Gf1`), mixing at 44.1 kHz stereo 16-bit directly
//! into the shared ring with zero Ring-1 traps for audio ports or sample
//! writes and zero `GuestBytes` for DMA.

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU32, Ordering};

use dos_abi::{DOS_PCM_RING_VA, PCM_RING_DATA_OFF, PCM_RING_FRAMES, PCM_RING_PAGES, SYS_PCM};
use crate::{flat_read_u8, flat_read_u16, os_syscall5};

const SAMPLE_RATE: u32 = 44_100;
const RING_DATA_WORD_OFF: usize = PCM_RING_DATA_OFF / 4;
const RING_FRAMES: usize = PCM_RING_FRAMES as usize;
const RING_MASK: usize = RING_FRAMES - 1;
const RING_WORDS: usize = PCM_RING_PAGES * (arch_abi::PAGE_SIZE / 4);
/// Stack scratch buffer for mixing (~23 ms per chunk).
const MIX_CHUNK_FRAMES: usize = 1024;
/// Cap how much audio we render in a single tick (~50 ms).
const MAX_TICK_FRAMES: usize = 2048;

const SPEAKER_SCALE_Q16: i32 = 1_454;
const GUS_SCALE_Q16: i32 = 65_536;

// =============================================================================
// 8237 DMA shadow (tracks guest addr/count/page/mode for Ring-3 DMA cards)
// =============================================================================

#[derive(Clone, Copy, Default)]
struct DmaProg {
    addr: u16,
    count: u16,
    page: u8,
    mode: u8,
}

const DMA_PAGE_PORT: [(u16, usize); 7] = [
    (0x87, 0), (0x83, 1), (0x81, 2), (0x82, 3),
    (0x8B, 5), (0x89, 6), (0x8A, 7),
];

struct DmaShadow {
    ch: [DmaProg; 8],
    ff_lo: bool,
    ff_hi: bool,
}

impl DmaShadow {
    const fn new() -> Self {
        Self {
            ch: [DmaProg { addr: 0, count: 0, page: 0, mode: 0 }; 8],
            ff_lo: false,
            ff_hi: false,
        }
    }

    fn snoop_write(&mut self, port: u16, val: u8) {
        for &(p, chan) in &DMA_PAGE_PORT {
            if p == port {
                self.ch[chan].page = val;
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
                let r = if is_count { &mut self.ch[chan].count } else { &mut self.ch[chan].addr };
                if !flip {
                    *r = (*r & 0xFF00) | u16::from(val);
                } else {
                    *r = (*r & 0x00FF) | (u16::from(val) << 8);
                }
            }
            0x0B => {
                let chan = chan_base + (val & 0x03) as usize;
                self.ch[chan].mode = val;
            }
            0x0C | 0x0D => {
                if hi { self.ff_hi = false; } else { self.ff_lo = false; }
            }
            _ => {}
        }
    }

    fn chan_gpa_len(&self, ch: usize) -> (u32, u32) {
        let p = &self.ch[ch];
        if ch >= 4 {
            ((u32::from(p.page) << 16) | (u32::from(p.addr) << 1), (u32::from(p.count) + 1) * 2)
        } else {
            ((u32::from(p.page) << 16) | u32::from(p.addr), u32::from(p.count) + 1)
        }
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
        if psp == 0 || psp == self.configured_psp {
            return;
        }
        self.configured_psp = psp;
        self.card.power_off();
        self.present = false;
        self.base = 0x240;
        self.irq = 5;
        self.dma_ch = 3;

        let env_seg = unsafe { flat_read_u16(((psp as u32) << 4) + 0x2C) };
        if env_seg == 0 {
            return;
        }
        let mut cursor = (env_seg as u32) << 4;
        let limit = cursor.saturating_add(32768);
        let mut line = [0u8; 128];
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
            if len > 9 && eq_ascii_ci(&line[..9], b"ULTRASND=") {
                self.parse_ultrasnd(&line[9..len]);
                break;
            }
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

    fn service_dma(&mut self, dma: &DmaShadow) {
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
// Unified Ring-3 Audio State & Mixer
// =============================================================================

struct AudioState {
    pcm_handle: u32,
    last_ns: u64,
    frac_ns: u64,
    spk_enabled: bool,
    spk: sound::speaker::Speaker,
    dma: DmaShadow,
    gus: Option<GusState>,
}

struct AudioCell(UnsafeCell<AudioState>);
unsafe impl Sync for AudioCell {}

static AUDIO: AudioCell = AudioCell(UnsafeCell::new(AudioState {
    pcm_handle: 0,
    last_ns: 0,
    frac_ns: 0,
    spk_enabled: false,
    spk: sound::speaker::Speaker::new(),
    dma: DmaShadow::new(),
    gus: None,
}));

#[inline]
fn state_mut() -> &'static mut AudioState {
    unsafe { &mut *AUDIO.0.get() }
}

impl AudioState {
    fn gus_mut(&mut self) -> &mut GusState {
        let g = self.gus.get_or_insert_with(GusState::new);
        g.ensure_configured();
        g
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

    fn is_active(&self) -> bool {
        self.spk_enabled
            || self.gus.as_ref().is_some_and(|g| g.present && g.card.mixing())
    }

    fn pump(&mut self, now_ns: u64, vpic: Option<&mut pc_chipset::vpic::VirtualPic>) {
        if self.last_ns == 0 {
            self.last_ns = now_ns;
            return;
        }
        let elapsed = now_ns.saturating_sub(self.last_ns);
        self.last_ns = now_ns;

        if let Some(gus) = self.gus.as_mut() {
            if gus.present && elapsed > 0 {
                let _ = gus.card.advance(elapsed, None);
                if (gus.card.take_irq() || gus.card.wants_service())
                    && let Some(pic) = vpic
                    && gus.irq < 16
                {
                    pic.raise(gus.irq);
                }
            }
        }

        if !self.is_active() {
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
        while remaining > 0 {
            let n = remaining.min(MIX_CHUNK_FRAMES);
            for slot in &mut mix[..n] {
                *slot = (0, 0);
            }
            if self.spk_enabled {
                self.spk.mix_into(SAMPLE_RATE, (SPEAKER_SCALE_Q16, SPEAKER_SCALE_Q16), &mut mix[..n]);
            }
            if let Some(gus) = self.gus.as_mut() {
                if gus.present {
                    gus.card.mix_into(SAMPLE_RATE, (GUS_SCALE_Q16, GUS_SCALE_Q16), &mut mix[..n]);
                }
            }
            for &(l, r_s) in &mix[..n] {
                let li = l.clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16 as u16;
                let ri = r_s.clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16 as u16;
                let packed = u32::from(li) | (u32::from(ri) << 16);
                words[RING_DATA_WORD_OFF + ((w as usize) & RING_MASK)]
                    .store(packed, Ordering::Relaxed);
                w = w.wrapping_add(1);
            }
            remaining -= n;
        }
        words[0].store(w, Ordering::Release);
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

pub(crate) fn port_in(port: u16, now_ns: u64) -> Option<u8> {
    let st = state_mut();
    let gus = st.gus_mut();
    if gus.owns(port) {
        let _ = now_ns;
        return Some(gus.card.port_in(port));
    }
    None
}

/// Handle a Ring-3 audio port write. Returns `Some(irq_raised)` if owned by a
/// Ring-3 audio device, or `None` to fall through to chipset/kernel.
pub(crate) fn port_out(
    port: u16,
    val: u8,
    now_ns: u64,
    vpic: &mut pc_chipset::vpic::VirtualPic,
) -> Option<bool> {
    let st = state_mut();
    st.dma.snoop_write(port, val);
    // Avoid borrowing `st.dma` and `st.gus` simultaneously by initializing first.
    let _ = st.gus_mut();
    let gus = st.gus.as_mut().unwrap();
    if !gus.owns(port) {
        return None;
    }
    let _ = now_ns;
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
    Some(raised)
}

pub(crate) fn tick(now_ns: u64, vpic: &mut pc_chipset::vpic::VirtualPic) {
    state_mut().pump(now_ns, Some(vpic));
}
