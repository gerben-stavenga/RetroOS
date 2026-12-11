//! Sound Blaster (SB16 DSP + CT1745 mixer + the OPL on the same card).
//!
//! The emulated half of a Sound Blaster: the DSP command state machine, the
//! mixer register file, the play cursor, and the FM synth this card carries.
//! A host that has a *real* card wraps this and never instantiates it.
//!
//! Passive like every card in this crate — but the SB is the one that shows
//! why the contract is shaped the way it is. **It owns no sample memory.**
//! The GUS files its samples into its own DRAM and plays from there, so its
//! mix reads memory the card owns. The SB DSP streams the guest's DMA ring
//! straight to its DAC, so at mix time it needs bytes that live in *guest*
//! memory, which a passive card cannot reach.
//!
//! `advance` is a pull interface: a mix step returns a DMA read action, and
//! the host feeds its result back into the same step. The card borrows those
//! bytes to render; it never stores or dereferences a guest address. Clock
//! steps report IRQ edges and retain the existing producer-clock pacing.

use crate::opl;
use alloc::boxed::Box;

/// How a *guest* is wired to a Sound Blaster: the ports it decodes, the IRQ
/// line it hooks, the DMA channels it programs. On a PC this is what the
/// `BLASTER` environment variable declares, and it describes the guest's
/// belief, never the silicon — a real card may sit at a different base on
/// different straps, and whoever passes traffic through translates.
///
/// It lives beside the card model because both sides of the XOR need it: the
/// emulated card decodes these ports, and a host driving real hardware needs
/// exactly these numbers to know what to translate.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Wiring {
    /// DSP/mixer port base the guest decodes (`BLASTER A`).
    pub io_base: u16,
    /// IRQ raised on the guest's interrupt controller (`BLASTER I`).
    pub irq: u8,
    /// The guest's 8-bit DMA channel, 0..3 (`BLASTER D`).
    pub dma8: u8,
    /// The guest's 16-bit DMA channel, 5..7 (`BLASTER H`).
    pub dma16: u8,
}

/// How long the DSP keeps the canonical stream open after playback stops,
/// feeding silence (see [`Sb::owns_sink`]). Long enough to bridge
/// per-animation-frame sound-effect re-triggers (~150 ms), short enough that
/// FM music isn't held at the DSP rate for long once effects go quiet.
const DSP_HANGOVER_NS: u64 = 300_000_000;

/// CT1745 (SB16) mixer attenuation table: a 5-bit level in bits 7:3 of the
/// volume register, 2 dB per step, as a linear amplitude out of 32767. Taken
/// verbatim from 86Box `src/sound/snd_sb.c` (`sb_att_2dbstep_5bits`), whose
/// comment notes the 32767 ceiling deliberately leaves ~6 dB of headroom.
const ATT_2DB_5BIT: [u16; 32] = [
    25, 32, 41, 51, 65, 82, 103, 130, 164, 206,
    260, 327, 412, 519, 653, 822, 1036, 1304, 1641, 2067,
    2602, 3276, 4125, 5192, 6537, 8230, 10362, 13044, 16422, 20674,
    26027, 32767,
];

/// Preserve the card's FM/PCM balance on the common unity-PCM scale.
/// The former output convention used PCM / 3 and OPL * 47000/65536.
/// Removing PCM's divisor requires the same factor of three on OPL.
/// Guest FM/master controls apply afterwards; only the final sink clips.
const FM_SCALE_Q16: i32 = 47_000 * 3;

/// Combine two Q16 gains without overflowing i32 on the way.
const fn combine_q16(a: i32, b: i32) -> i32 {
    ((a as i64 * b as i64) >> 16) as i32
}

/// The CT1745 (SB16) mixer register file.
///
/// Every volume register is a 5-bit level in bits 7:3 (2 dB/step, see
/// [`ATT_2DB_5BIT`]). The older register maps are *aliases*, exactly as on the
/// real chip: an SB Pro game writing 0x22/0x04/0x26 and an SB1/2 game writing
/// 0x02/0x06 both land in the same 0x30-0x35 pairs, so one code path serves
/// every generation. Games really do set these — they were previously accepted
/// and dropped, so a game turning its SFX down changed nothing.
#[derive(Clone, Copy)]
pub struct Mixer {
    regs: [u8; 256],
}

impl Mixer {
    /// Power-on state. `const`: the whole card is built in a const fn, so the
    /// defaults are spelled out here rather than via `reset()`.
    pub const fn new() -> Self {
        let mut regs = [0u8; 256];
        regs[0x30] = 0xF8; regs[0x31] = 0xF8; // master L/R
        regs[0x32] = 0xF8; regs[0x33] = 0xF8; // voice  L/R
        regs[0x34] = 0xF8; regs[0x35] = 0xF8; // FM     L/R
        regs[0x36] = 0xF8; regs[0x37] = 0xF8; // CD     L/R
        regs[0x3B] = 0x80;                    // PC speaker
        regs[0x04] = 0xEE; regs[0x22] = 0xEE; // legacy views of the same levels
        regs[0x26] = 0xEE; regs[0x28] = 0xEE;
        Mixer { regs }
    }

    /// Power-on / mixer-index-0 reset. Defaults are 86Box's `sb_ct1745_mixer_reset`:
    /// master, voice, FM and CD all at maximum (0xF8 → level 31 → unity), line/mic
    /// muted. A game that never touches the mixer gets full volume.
    pub fn reset(&mut self) {
        *self = Mixer::new();
    }

    pub fn read(&self, index: u8) -> u8 {
        self.regs[index as usize]
    }

    pub fn write(&mut self, index: u8, val: u8) {
        if index == 0x00 {
            self.reset();
            return;
        }
        self.regs[index as usize] = val;
        // Legacy maps alias into the SB16 pairs (86Box snd_sb.c, CT1745 write).
        // `| 0x8` is the chip's low-bit fill when a coarser register is widened
        // into the 5-bit one. SB1/2 (0x02/0x06) carry one mono nibble in bits
        // 3:0; SB Pro (0x22/0x04/0x26) carry L in bits 7:4 and R in bits 3:0.
        let mono = ((val & 0x0F) << 4) | 0x8;
        let left = (val & 0xF0) | 0x8;
        let right = ((val & 0x0F) << 4) | 0x8;
        match index {
            0x02 => { self.regs[0x30] = mono; self.regs[0x31] = mono; }      // SB1/2 master
            0x06 => { self.regs[0x34] = mono; self.regs[0x35] = mono; }      // SB1/2 FM
            0x08 => { self.regs[0x36] = mono; self.regs[0x37] = mono; }      // SB1/2 CD
            0x22 => { self.regs[0x30] = left; self.regs[0x31] = right; }     // SB Pro master
            0x04 => { self.regs[0x32] = left; self.regs[0x33] = right; }     // SB Pro voice
            0x26 => { self.regs[0x34] = left; self.regs[0x35] = right; }     // SB Pro FM
            0x28 => { self.regs[0x36] = left; self.regs[0x37] = right; }     // SB Pro CD
            _ => {}
        }
    }

    /// Linear gain (Q16, unity = 65536) for a CT1745 volume register.
    fn level_q16(&self, reg: usize) -> i32 {
        // Preserve the attenuation curve, with 100% exactly unity in Q16.
        i32::from(ATT_2DB_5BIT[(self.regs[reg] >> 3) as usize]) * 65_536 / 32_767
    }

    /// DSP PCM gain: guest voice × master, unity at 100% on both controls.
    pub fn voice_gain_q16(&self) -> (i32, i32) {
        let m = (self.level_q16(0x30), self.level_q16(0x31));
        (combine_q16(self.level_q16(0x32), m.0),
         combine_q16(self.level_q16(0x33), m.1))
    }

    /// The PCM scale is independent of the sink receiving the samples.
    pub fn voice_gain_q16_physical(&self) -> (i32, i32) {
        self.voice_gain_q16()
    }

    /// (left, right) Q16 gain the FM synth is summed at: fm × master × (141000/65536).
    pub fn fm_gain_q16(&self) -> (i32, i32) {
        let m = (self.level_q16(0x30), self.level_q16(0x31));
        (
            combine_q16(combine_q16(self.level_q16(0x34), m.0), FM_SCALE_Q16),
            combine_q16(combine_q16(self.level_q16(0x35), m.1), FM_SCALE_Q16),
        )
    }

    /// Use the same normalized OPL samples for every PCM sink.
    pub fn fm_gain_q16_physical(&self) -> (i32, i32) {
        self.fm_gain_q16()
    }
}

impl Default for Mixer {
    fn default() -> Self {
        Self::new()
    }
}

/// A DSP start-playback command the card has fully decoded, handed back to the
/// host so it can supply the ring geometry. The card knows *what kind* of
/// transfer the guest asked for; only the host can say where the guest's DMA
/// controller is pointing.
#[derive(Clone, Copy)]
pub struct Start {
    /// 8 or 16 bits per sample — also which DMA channel the host should read.
    pub bits: u8,
    pub stereo: bool,
    /// SB16 mode byte bit 4; legacy 8-bit commands use unsigned samples.
    pub signed: bool,
    /// Single-cycle (play once, IRQ, stop) vs auto-init (loop the ring).
    pub single: bool,
    /// Transfer length carried by the command itself, when it had one.
    pub block_override: Option<u16>,
}

/// Explicit inputs to one card transition. Rendering and device time are
/// separate clocks: generating a buffered frame must not deliver its IRQ.
pub enum Step<'a> {
    Clock { now: u64, produced: u64 },
    Mix {
        rate: u32,
        position_q32: u64,
        step_q32: u64,
        block: &'a mut [(i32, i32)],
        physical: bool,
    },
}

/// External actions from a transition. The host delivers IRQ edges and runs
/// DMA itself, then passes the completion back with the same mix step.
pub struct Effects<'a> {
    pub irq: bool,
    pub dma: Option<crate::dma::Request<'a>>,
}

/// Source-frame coordinates, internal to the renderer. No guest address.
struct Window {
    frame_bytes: u32,
    buf_frames: u32,
    first: u64,
    end: u64,
    source_frames: usize,
}

/// The DSP state a real Sound Blaster will not tell you.
///
/// Rate (0x40 time constant or 0x41 direct), block size (0x48), and the
/// transfer format carried by the start command do not read back off silicon.
/// The D1h/D3h status flag is the lone exception (D8h reports it). A card that
/// changes hands can therefore only be restored from a model that watched the
/// writes go past. That is what this carries.
#[derive(Clone, Copy, Debug)]
pub struct DspState {
    pub rate: u32,
    /// 8 or 16 bits per sample — also which DMA channel carries it.
    pub bits: u8,
    pub stereo: bool,
    /// Sample encoding selected by the last playback command.
    pub signed: bool,
    /// Single-cycle vs auto-init, as the start command chose.
    pub single: bool,
    /// DSP block size (0x48), in transfers minus one.
    pub block: u16,
    pub speaker: bool,
    /// Whether a transfer is running: the difference between "program this
    /// card" and "program it and start it".
    pub playing: bool,
}

/// Maximum playback rate exposed by the emulated SB16 DSP.
const MAX_OUTPUT_RATE: u32 = 44_100;

/// The emulated Sound Blaster: DSP + mixer + the FM synth on the same card.
pub struct Sb {
    // ── wiring the host strapped this card to (BLASTER), for decode/readback ──
    io_base: u16,
    irq: u8,
    dma8: u8,
    dma16: u8,

    /// DSP read-buffer FIFO (reset 0xAA, version bytes …) the guest pops from
    /// `base+0x0A`; `out_len` valid bytes starting at `out[0]`.
    out: [u8; 4],
    out_len: u8,
    /// Command awaiting parameter bytes (`None` = idle), and the parameters
    /// collected so far. SB DSP commands take 0–3 parameter bytes.
    cmd: Option<u8>,
    params: [u8; 3],
    param_got: u8,
    param_need: u8,
    /// Last value written to `base+0x06` (DSP reset register); the 1→0 edge
    /// triggers the reset handshake.
    reset_prev: u8,
    /// DSP test register (write 0xE4 → store, read 0xE8 → return). Some card
    /// detection routines round-trip a byte through it to confirm a real DSP.
    test_reg: u8,
    /// SB16 mixer register index (port base+4 write); its data port is base+5.
    mixer_index: u8,
    /// CT1745 mixer register file — the guest's volume settings.
    mixer: Mixer,
    /// Mixer reg 0x82 IRQ status: bit0 = 8-bit DMA IRQ pending, bit1 = 16-bit.
    /// Set when the SB IRQ is raised (by playback width); cleared when the guest
    /// acks (reads base+0xE for 8-bit / base+0xF for 16-bit). A 16-bit driver
    /// reads this to confirm "that was a *16-bit* DMA interrupt".
    irq_status: u8,
    /// DSP 0xF2/0xF3 (trigger 8-/16-bit IRQ) latched, same bit layout as
    /// `irq_status`. The BLASTER IRQ probe: drivers hook every candidate line,
    /// send 0xF2, and keep whichever handler fired — no IRQ means "broken card"
    /// (PoP 1.0 then drops sound entirely, AdLib included).
    trigger_irq: u8,
    /// DSP 80h output-silence completion time. This command clocks samples
    /// without DMA and raises the 8-bit completion IRQ when they have elapsed.
    silence_until_ns: u64,

    /// DSP 0xD1/0xD3 speaker-status flag. On the DSP 4.xx we expose it has no
    /// effect on PCM output; D8h merely reports it. It is write-only except
    /// through that command, so retain it when a card changes owner.
    speaker: bool,
    /// True between a `start playback` command and a stop/reset.
    playing: bool,
    /// Paused by D0h/D5h and eligible for D4h/D6h continuation. This is not
    /// synonymous with idle: an exited auto-init transfer must stay stopped.
    paused: bool,
    rate: u32,        // output sample rate (Hz)
    bits: u8,         // 8 or 16
    stereo: bool,     // false = mono, true = interleaved L/R
    signed: bool,     // SB16 DMA sample encoding
    block_param: u16, // DSP block size set by 0x48 (transfers − 1)
    /// Single-cycle DMA (DSP 0x14/0x91/0xC0/0xB0 without the auto-init bit):
    /// play one DSP block, raise the IRQ at the end, then stop. DSP auto-init
    /// repeats that block; the DMA controller's own auto-init is independent.
    single: bool,

    /// Ring geometry, as the host reported it at `begin`.
    buf_frames: u32,   // ring length in frames
    dma_auto_init: bool,
    dma_start_frame: u32,
    block_frames: u32, // frames between SB IRQs (one DMA block)
    /// Guest-visible frames produced since playback start (monotonic). The DMA
    /// down-count derives from this, and block IRQs fire as the CPU-clocked
    /// mixer consumes frames from the guest ring. The final speaker sink plays
    /// those frames later; its pipe latency is not part of the emulated card.
    cursor: u64,
    next_irq: u64,    // cursor value of the next block boundary (IRQ point)
    /// This DSP playback (re)started: tell the host to reset its incremental
    /// source phase to DSP frame zero.
    restarted: bool,
    /// Block IRQs raised / serviced (guest read the DMA count or status port —
    /// poll-bool/poll-dma/irq-mix all do). Their gap is the commit horizon: a
    /// serviced block means the guest has refilled its slot, so the ring is
    /// committed one full lap past it.
    blocks_done: u64,
    blocks_acked: u64,
    /// Read counter behind the write-status busy flicker (see `base+0x0C`):
    /// bit 3 alternates the busy bit every 8 reads mid-transfer.
    write_busy: u8,
    /// The DSP owns the canonical sink beyond `playing`: after a single-cycle
    /// sample completes (or the guest pauses), the stream is held open for
    /// [`DSP_HANGOVER_NS`] feeding silence (FM still mixed in) instead of being
    /// torn down. Sound-effect chains re-trigger every ~150 ms (PoP's gate
    /// grinding); stopping the sink per sample meant a stream park/re-prime —
    /// and a rate flip against the FM free-run — around every effect.
    stream_hold: bool,
    /// Host clock when playback last stopped (hangover anchor).
    done_ns: u64,
    /// The last single-cycle transfer ran to terminal count: the guest-visible
    /// current-count reads 0xFFFF (the real 8237's post-TC underflow) until the
    /// channel is restarted. Completion pollers key on this (PoP 1.4's digi.drv
    /// waits for it after its level-transition sample — an IRQ alone does not
    /// unpark it).
    dma_tc: bool,
    /// 8237 status-register TC bits, one per global channel, accumulated since
    /// the last status read; reading a controller's status register clears its
    /// four bits, exactly like the real chip.
    tc_status: u8,

    /// FM synthesis (OPL2/OPL3). Lazily created on the first FM register write
    /// — the chip is ~20 KB and most programs never touch FM.
    opl: Option<Box<opl::Fm>>,
    native_fm: bool,
}

impl Sb {
    /// A powered-down card on the SB16 defaults (A220 I7 D1 H5).
    pub const fn new() -> Self {
        Sb {
            io_base: 0x220, irq: 7, dma8: 1, dma16: 5,
            out: [0; 4], out_len: 0,
            cmd: None, params: [0; 3], param_got: 0, param_need: 0,
            reset_prev: 0, test_reg: 0,
            mixer_index: 0, mixer: Mixer::new(), irq_status: 0, trigger_irq: 0,
            silence_until_ns: 0,
            speaker: false,
            playing: false, paused: false,
            rate: 22050, bits: 8, stereo: false, signed: false, block_param: 0,
            single: false,
            buf_frames: 0, dma_auto_init: false, dma_start_frame: 0, block_frames: 0,
            cursor: 0, next_irq: 0,
            restarted: false,
            blocks_done: 0, blocks_acked: 0,
            write_busy: 0, dma_tc: false, tc_status: 0,
            stream_hold: false, done_ns: 0,
            opl: None, native_fm: false,
        }
    }

    /// Strap the card: port base and the IRQ/DMA numbers it reports back
    /// through the mixer's configuration registers. The host owns the actual
    /// wiring (the guest's `BLASTER=` contract); these are for decode and
    /// readback only — the card never dereferences a channel number.
    pub fn set_wiring(&mut self, io_base: u16, irq: u8, dma8: u8, dma16: u8) {
        self.io_base = io_base;
        self.irq = irq;
        self.dma8 = dma8;
        self.dma16 = dma16;
    }

    fn push_out(&mut self, b: u8) {
        if (self.out_len as usize) < self.out.len() {
            self.out[self.out_len as usize] = b;
            self.out_len += 1;
        }
    }

    fn pop_out(&mut self) -> u8 {
        if self.out_len == 0 { return 0; }
        let b = self.out[0];
        self.out.copy_within(1..self.out_len as usize, 0);
        self.out_len -= 1;
        b
    }

    // ── ports ────────────────────────────────────────────────────────────

    /// Guest IN from a DSP/mixer/FM port.
    pub fn port_read(&mut self, p: u16) -> u8 {
        // OPL status register: a read of any FM window port returns the timer
        // status. Bits 1-2 are always 0 — the "this is an OPL3" answer type
        // probes look for. Before any FM write there is no chip yet: power-on
        // status is 0 anyway.
        if opl::decode_port(self.io_base, p).is_some() {
            return self.opl.as_ref().map_or(0, |o| o.status());
        }
        match p.wrapping_sub(self.io_base) {
            0x05 => match self.mixer_index {          // mixer data
                0x82 => self.irq_status,              // IRQ status (8/16-bit)
                0x80 => match self.irq {              // IRQ select
                    2 | 9 => 0x01, 5 => 0x02, 7 => 0x04, 10 => 0x08, _ => 0x04,
                },
                0x81 => (1u8 << (self.dma8 & 7)) | (1u8 << (self.dma16 & 7)), // DMA select
                // Everything else is the mixer register file: a game that
                // read-modify-writes a volume must see back what it set.
                i => self.mixer.read(i),
            },
            0x0A => self.pop_out(),                   // DSP read data
            // DSP write-buffer status: while a single-cycle transfer is in
            // flight, bit 7 (busy) FLICKERS — on the real chip it's a per-byte
            // buffer status, pulsing as the DSP services DMA between command
            // bytes (that's why 0xD0/pause can be sent mid-transfer at all).
            // Alternate it every 8 reads, DOSBox's proven model: a driver
            // waiting for busy sees it within 8 reads and one waiting for the
            // busy→idle edge sees that within 16 — microseconds, never a
            // block-long stall. PoP's per-frame "stop digitized sound" routine
            // needs BOTH: with always-ready it spins forever on wait-for-busy
            // (end-door hang); with busy-held-for-the-block it stalls a full
            // sample per game frame (1 fps, staccato gate grinding). Idle DSP
            // reads always-ready.
            0x0C => {
                if (self.playing && self.single) || self.silence_until_ns != 0 {
                    self.write_busy = self.write_busy.wrapping_add(1);
                    if self.write_busy & 8 != 0 { 0x80 } else { 0x00 }
                } else {
                    0x00
                }
            }
            0x0E => {                                 // read-status / 8-bit IRQ ack
                self.irq_status &= !0x01;             // reading acks the 8-bit IRQ
                self.blocks_acked = self.blocks_done; // block serviced: extend commit
                if self.out_len > 0 { 0x80 } else { 0x00 }
            }
            0x0F => {                                 // 16-bit IRQ ack
                self.irq_status &= !0x02;
                self.blocks_acked = self.blocks_done;
                0x00
            }
            _ => 0xFF,
        }
    }

    /// Guest OUT to a DSP/mixer/FM port. Returns a decoded start-playback
    /// command when one completed: the host must answer it with [`Sb::begin`],
    /// because only the host can read the guest's DMA controller.
    pub fn port_write(&mut self, p: u16, val: u8, now: u64) -> Option<Start> {
        // OPL2/OPL3 FM (AdLib 0x388-0x38B, or the SB mirrors at io_base+0..3
        // and +8/+9): address latch + data writes into the FM synth, created
        // on first touch.
        if let Some(port) = opl::decode_port(self.io_base, p) {
            self.opl
                .get_or_insert_with(|| Box::new(opl::Fm::new(now, self.native_fm)))
                .write(now, port, val);
            return None;
        }
        match p.wrapping_sub(self.io_base) {
            0x04 => self.mixer_index = val,                    // mixer register select
            0x05 => self.mixer.write(self.mixer_index, val),   // mixer data
            0x06 => {
                // DSP reset: a 1→0 edge triggers the reset handshake.
                if self.reset_prev == 1 && val == 0 {
                    self.playing = false;
                    self.paused = false;
                    self.stream_hold = false;
                    // This resets only the SB DSP. The canonical sink is
                    // shared: GUS music or OPL may still be contributing, so
                    // the host powers it down only when every source is idle.
                    self.cmd = None;
                    self.param_got = 0;
                    self.out_len = 0;
                    self.silence_until_ns = 0;
                    self.push_out(0xAA); // reset acknowledge
                }
                self.reset_prev = val;
            }
            0x0C => return self.dsp_byte(val, now),            // DSP command / parameter
            _ => {}                                            // unmodeled: ignored
        }
        None
    }

    /// Feed one byte to the DSP command FSM: a parameter for the in-flight
    /// command, or the start of a new one.
    fn dsp_byte(&mut self, val: u8, now: u64) -> Option<Start> {
        if let Some(cmd) = self.cmd {
            self.params[self.param_got as usize] = val;
            self.param_got += 1;
            if self.param_got >= self.param_need {
                let start = self.exec(cmd, now);
                self.cmd = None;
                self.param_got = 0;
                return start;
            }
            return None;
        }
        // Parameter count by command (only the subset DSP clients use here).
        let need = match val {
            0x40 | 0xE0 | 0xE4 => 1,              // time constant; ident byte; test-reg write
            0x14 | 0x41 | 0x42 | 0x48 | 0x80 => 2, // single-cycle len, out/in rate, block, silence
            0xB0..=0xCF => 3,                      // SB16 16/8-bit DMA: mode + length lo/hi
            _ => 0,                               // 0x1C/0x90/0x91/0xE8 etc. take no params
        };
        if need > 0 {
            self.cmd = Some(val);
            self.param_need = need;
            self.param_got = 0;
            None
        } else {
            self.exec(val, now)
        }
    }

    /// Execute a fully-parameterized DSP command.
    fn exec(&mut self, cmd: u8, now: u64) -> Option<Start> {
        let p = self.params;
        match cmd {
            0xE1 => {
                self.push_out(4); // DSP version 4.5 (SB16)
                self.push_out(5);
            }
            // Detection helpers some drivers use to confirm a real DSP:
            0xE0 => self.push_out(!p[0]),        // identification: return ~byte
            0xE4 => self.test_reg = p[0],        // write test register
            0xE8 => self.push_out(self.test_reg), // read test register back
            0xF2 => self.trigger_irq |= 0x01,    // trigger 8-bit IRQ (IRQ probe)
            0xF3 => self.trigger_irq |= 0x02,    // trigger 16-bit IRQ
            // On DSP 4.xx these only change the flag reported by D8h; unlike
            // older cards, neither command gates output or pauses DMA.
            0xD1 => self.speaker = true,
            0xD3 => self.speaker = false,
            0xD8 => self.push_out(if self.speaker { 0xFF } else { 0x00 }),
            0xD0 | 0xD5 => {                     // pause 8-/16-bit DMA
                if self.playing {
                    self.playing = false;
                    self.paused = true;
                }
            }
            0xD4 | 0xD6 => {                     // continue 8-/16-bit DMA
                if self.paused {
                    self.playing = true;
                    self.paused = false;
                    self.stream_hold = true;
                }
            }
            0xD9 | 0xDA => {                     // exit 16-/8-bit auto-init
                self.playing = false;
                self.paused = false;
                self.done_ns = now;
            }
            0x40 => {
                let tc = p[0] as u32;
                // The million is the DSP time-constant clock, not a supported
                // output ceiling. Values near 255 otherwise manufacture rates
                // up to 1 MHz that no SB16 can play.
                self.rate = (1_000_000 / (256 - tc)).min(MAX_OUTPUT_RATE);
            }
            0x41 | 0x42 => {
                // On real SB16 hardware (CT1741 DSP 4.xx), 0x41 (output rate)
                // and 0x42 (input rate) share a single rate register; apps
                // like FastTracker II write 0x42 to set the playback rate.
                let programmed = ((p[0] as u32) << 8) | p[1] as u32;
                self.rate = programmed.min(MAX_OUTPUT_RATE);
            }
            0x48 => self.block_param = (p[0] as u16) | ((p[1] as u16) << 8),
            0x80 => {
                // The count is samples minus one, in the DSP's current output
                // time base. No DMA bytes move, but the normal 8-bit IRQ fires
                // when the silent interval ends.
                let samples = u64::from((p[0] as u16) | ((p[1] as u16) << 8)) + 1;
                let duration = (u128::from(samples) * 1_000_000_000u128)
                    .div_ceil(u128::from(self.rate.max(1))) as u64;
                self.silence_until_ns = now.saturating_add(duration.max(1));
            }
            // Legacy 8-bit mono output. 0x1C/0x90 = auto-init (block from 0x48);
            // 0x14 carries its single-cycle transfer length in the command.
            // 0x91 has no length parameters and falls back to the DMA count.
            0x1C | 0x90 => {
                return Some(Start { bits: 8, stereo: false, signed: false, single: false, block_override: None });
            }
            0x14 => {
                return Some(Start {
                    bits: 8, stereo: false, signed: false, single: true,
                    block_override: Some((p[0] as u16) | ((p[1] as u16) << 8)),
                });
            }
            0x91 => {
                return Some(Start { bits: 8, stereo: false, signed: false, single: true, block_override: None });
            }
            // SB16 8-/16-bit output: mode byte + 16-bit length. Opcode bit 2
            // selects auto-init; bit 1 independently enables FIFO. HMI uses
            // B4h (auto-init without FIFO), while newer drivers often use B6h.
            // (0xC8.., 0xB8.. are input/ADC — ignored.)
            0xC0..=0xC7 => {
                return Some(Start {
                    bits: 8,
                    stereo: p[0] & 0x20 != 0,
                    signed: p[0] & 0x10 != 0,
                    single: cmd & 0x04 == 0,
                    block_override: Some((p[1] as u16) | ((p[2] as u16) << 8)),
                });
            }
            0xB0..=0xB7 => {
                return Some(Start {
                    bits: 16,
                    stereo: p[0] & 0x20 != 0,
                    signed: p[0] & 0x10 != 0,
                    single: cmd & 0x04 == 0,
                    block_override: Some((p[1] as u16) | ((p[2] as u16) << 8)),
                });
            }
            _ => {}
        }
        None
    }

    /// Answer a [`Start`]: begin playback over the ring the host just read out
    /// of the guest's DMA controller.
    ///
    /// `len_bytes` bounds the source geometry; only the host knows its address.
    /// `dma_auto_init` is the controller's loop bit. `dma_start_frame` is its
    /// current position, which survives a DSP restart without DMA reprogramming.
    pub fn begin(&mut self, s: Start, len_bytes: u32, dma_auto_init: bool, dma_start_frame: u32) {
        self.bits = s.bits;
        self.stereo = s.stereo;
        self.signed = s.signed;
        self.single = s.single;
        self.paused = false;
        if let Some(b) = s.block_override {
            self.block_param = b;
        }
        let channels = if s.stereo { 2u32 } else { 1 };
        let frame_bytes = (s.bits as u32 / 8) * channels;
        self.buf_frames = len_bytes.checked_div(frame_bytes).unwrap_or(0);
        self.dma_auto_init = dma_auto_init;
        self.dma_start_frame = dma_start_frame % self.buf_frames.max(1);
        // The DSP command and the DMA controller have independent counters.
        // A looping DMA buffer can wrap many times before a single DSP block
        // ends (Death Rally uses 1,332 frames against a 32,768-frame block).
        // Auto-init raises an IRQ for each programmed DSP block.
        self.block_frames = if s.single {
            s.block_override
                .map(|n| ((n as u32 + 1) / channels).max(1))
                .unwrap_or(self.buf_frames.max(1))
                .min(if dma_auto_init { u32::MAX } else { self.buf_frames.max(1) })
        } else {
            // Block size is "transfers − 1"; a transfer is one sample/channel.
            ((self.block_param as u32 + 1) / channels).max(1)
        };
        self.cursor = 0;
        self.next_irq = self.block_frames as u64;
        self.blocks_done = 0;
        self.blocks_acked = 0;
        self.restarted = true; // host: reset its incremental DSP source phase
        // Tiny wiring probes retain the instruction-delayed completion path.
        // Ordinary single-cycle audio uses the same produced-sample clock as
        // auto-init; classifying all single-cycle playback as a timed probe
        // inserts a new pump delay at every buffer boundary.
        self.dma_tc = false; // restart re-loads the count registers
        self.playing = self.buf_frames > 0;
        if self.playing {
            self.stream_hold = true;
        }
    }

    /// Perform one transition without external effects. A mix with no
    /// completion returns a read request and leaves its output untouched.
    /// Feed the actual bytes back with the same step to render once. Short
    /// reads render only complete source frames; missing data contributes zero.
    pub fn advance(
        &mut self,
        step: Step<'_>,
        completion: Option<crate::dma::Completion<'_>>,
    ) -> Effects<'_> {
        match step {
            Step::Clock { now, produced } => Effects {
                irq: self.advance_clock(now, produced), dma: None,
            },
            Step::Mix { rate, position_q32, step_q32, block, physical } => {
                if !block.is_empty() {
                    let last = position_q32.wrapping_add(step_q32.wrapping_mul(block.len() as u64 - 1)) >> 32;
                    if let Some(mut window) = self.source_window(position_q32 >> 32, last) {
                        match completion {
                            None => return Effects { irq: false, dma: Some(crate::dma::Request::Read {
                                offset: ((window.first + u64::from(self.dma_start_frame)) % u64::from(window.buf_frames)) as usize * window.frame_bytes as usize,
                                bytes: window.source_frames * window.frame_bytes as usize,
                                wrap_bytes: Some(window.buf_frames as usize * window.frame_bytes as usize),
                            }) },
                            // This is a borrowed render window, not playback:
                            // TC/cursor readback follows the device clock below,
                            // independently of the final sink's buffered audio.
                            Some(crate::dma::Completion::Read { bytes, .. }) => {
                                window.end = window.end.min(window.first + (bytes.len() / window.frame_bytes as usize) as u64);
                                if physical {
                                    self.mix_dsp_physical(position_q32, step_q32, bytes, &window, block);
                                } else {
                                    self.mix_dsp(position_q32, step_q32, bytes, &window, block);
                                }
                            }
                            Some(crate::dma::Completion::Write { .. }) => return Effects { irq: false, dma: None },
                        }
                    }
                }
                if physical {
                    self.mix_fm_physical(rate, block);
                } else {
                    self.mix_fm(rate, block);
                }
                Effects { irq: false, dma: None }
            }
        }
    }

    // ── clock & interrupts ───────────────────────────────────────────────

    /// Advance the DSP's guest-visible clock and report whether the card wants
    /// its interrupt line raised.
    ///
    /// `produced` is the number of this card's frames the CPU-clocked mixer has
    /// consumed. The final HDA/AC'97/SB sink trails behind by its pipe depth and
    /// has no bearing on this DMA cursor. Also ends the hangover hold and
    /// completes single-cycle transfers at their exact source-frame boundary.
    fn advance_clock(&mut self, now: u64, produced: u64) -> bool {
        let mut raise = self.poll_timed_irq(now);
        if !self.playing {
            // Hangover: the host keeps the stream fed (silence + synths) while
            // `stream_hold` keeps `owns_sink` true; effect chains re-trigger
            // onto a hot stream instead of a park/re-prime.
            if self.stream_hold && now.saturating_sub(self.done_ns) >= DSP_HANGOVER_NS {
                self.stream_hold = false;
            }
            return raise;
        }
        let guest_now = produced;
        self.latch_cyclic_dma_wrap(self.cursor,
            if self.single { guest_now.min(self.next_irq) } else { guest_now });
        while self.playing && guest_now >= self.next_irq {
            raise |= self.block_irq();
            if self.single {
                self.finish_single(now);
            } else {
                self.next_irq += self.block_frames as u64;
            }
        }
        if self.playing {
            self.cursor = guest_now;
        }
        raise
    }

    /// The DSP silence command has an absolute completion time and needs no
    /// PCM producer wakeups while its DAC is idle.
    pub fn clock_deadline(&self) -> Option<u64> {
        (self.silence_until_ns != 0).then_some(self.silence_until_ns)
    }
    pub fn poll_timed_irq(&mut self, now: u64) -> bool {
        let mut raise = false;
        if self.silence_until_ns != 0 && now >= self.silence_until_ns {
            self.silence_until_ns = 0;
            raise = self.irq_status & 0x01 == 0;
            self.irq_status |= 0x01;
        }
        raise
    }

    /// A block boundary passed: advance the cursor over it and latch what a
    /// driver reads to identify the completion. Returns true only when the
    /// width-specific interrupt latch transitions clear→pending: an ISA SB
    /// produces one edge for that transition, while further completions before
    /// the DSP acknowledge coalesce behind the already-pending latch.
    fn block_irq(&mut self) -> bool {
        self.cursor = self.next_irq;
        self.blocks_done += 1;
        // Mixer IRQ-status bit by transfer width (16-bit drivers check this).
        let irq_bit = if self.bits == 16 { 0x02 } else { 0x01 };
        let raise = self.irq_status & irq_bit == 0;
        self.irq_status |= irq_bit;
        // A non-looping DMA controller reaches TC only at its own end.
        // Cyclic DMA wraps are latched independently in advance_clock.
        if !self.dma_auto_init
            && self.cursor + u64::from(self.dma_start_frame) >= u64::from(self.buf_frames)
        {
            let chan = if self.bits == 16 { self.dma16 } else { self.dma8 };
            self.tc_status |= 1 << (chan & 7);
        }
        raise
    }

    fn latch_cyclic_dma_wrap(&mut self, before: u64, after: u64) {
        if self.dma_auto_init && self.buf_frames != 0 {
            let ring = u64::from(self.buf_frames);
            let offset = u64::from(self.dma_start_frame);
            if (after + offset) / ring > (before + offset) / ring {
                let chan = if self.bits == 16 { self.dma16 } else { self.dma8 };
                self.tc_status |= 1 << (chan & 7);
            }
        }
    }

    /// Single DSP block completed. The stream stays held open
    /// through the hangover.
    ///
    /// Terminal count belongs to the 8237, NOT to us. The controller asserts
    /// it when ITS programmed count underflows — after `buf_frames` transfers
    /// — and a DSP that stops earlier simply leaves the controller partway
    /// down its count with no TC at all. The two lengths are set by separate
    /// commands (the 8237's by port 0x03, ours by the length bytes of a
    /// `0x14`-class command) and a guest is free to disagree with itself.
    ///
    /// We used to latch TC unconditionally here, which made this card the only
    /// one in the world where the DSP finishing implies the controller
    /// finishing. Demonstrated on 86Box: an 8237 armed for 256 bytes against a
    /// DSP told to move one transfer steps the count 00FF -> 00FE and never
    /// latches TC — while our card reported TC and a 0xFFFF count. A DOS
    /// program that programs the two differently, whether deliberately or by
    /// bug, saw a completion here that real hardware never gives it.
    ///
    /// A looping DMA controller instead reloads its own count on each lap,
    /// independently of the DSP's interrupt count.
    fn finish_single(&mut self, now: u64) {
        self.playing = false;
        self.paused = false;
        self.done_ns = now;
        if self.dma_auto_init { return; }
        if self.cursor + u64::from(self.dma_start_frame) < u64::from(self.buf_frames) {
            return; // DSP stopped short; the controller is still counting
        }
        self.dma_tc = true;
        let chan = if self.bits == 16 { self.dma16 } else { self.dma8 };
        self.tc_status |= 1 << (chan & 7);
    }

    /// A latched 0xF2/0xF3 trigger IRQ (the BLASTER IRQ probe) is pending:
    /// consume it and report that the line should go up. A real card answers
    /// within microseconds, so the host should sample this every slice.
    pub fn take_trigger(&mut self) -> bool {
        if self.trigger_irq == 0 {
            return false;
        }
        let raise = self.irq_status & self.trigger_irq != self.trigger_irq;
        self.irq_status |= self.trigger_irq;
        self.trigger_irq = 0;
        raise
    }

    /// Complete a single-cycle transfer too short for the host's pump clock to
    /// see, and report that the line should go up.
    ///
    /// A real card finishes a few-byte transfer in microseconds: the DSP
    /// command and its completion IRQ are, to the driver, back to back. A pump
    /// clock running once a millisecond puts the IRQ 1-2 ms late, which is an
    /// eternity to a driver probing how its card is wired: MONKEY2's
    /// SOUNBLAS.IMS arms a 1-byte transfer and re-masks the PIC a few
    /// instructions later, so on a fast backend it had already stopped
    /// listening and gave up with "Unable to initialize SoundDriver".
    pub fn take_probe(&mut self, now: u64) -> bool {
        if !self.short_probe_active() {
            return false;
        }
        let before = self.cursor;
        let raise = self.block_irq();
        self.latch_cyclic_dma_wrap(before, self.cursor);
        self.finish_single(now);
        raise
    }

    /// Whether this transfer needs the machine's sub-millisecond completion
    /// path rather than the regular audio clock.
    pub fn short_probe_active(&self) -> bool {
        self.single && self.playing
            && self.block_frames as u64 * 1_000_000_000
                < self.rate.max(1) as u64 * 1_000_000
    }

    // ── state the host's mixer pump asks about ───────────────────────────

    /// Playing, or holding the stream open through the hangover.
    pub fn owns_sink(&self) -> bool {
        self.playing || self.stream_hold
    }

    /// Rate the DSP stream runs the host's mixer session at.
    pub fn rate(&self) -> u32 {
        self.rate
    }

    /// A DSP playback (re)started since the last call: the host resets its
    /// incremental DSP source phase.
    pub fn take_restart(&mut self) -> bool {
        core::mem::take(&mut self.restarted)
    }

    /// Whether the FM synth wants the canonical stream held open (voices
    /// sounding, or the driver wrote between notes recently).
    pub fn fm_audible(&self, now: u64) -> bool {
        self.opl.as_ref().is_some_and(|o| o.audible(now))
    }

    pub fn fm_registers(&self) -> Option<&opl::Registers> {
        self.opl.as_ref().map(|fm| fm.registers())
    }

    pub fn set_native_fm(&mut self, native: bool) {
        self.native_fm = native;
        if let Some(fm) = &mut self.opl {
            if native { fm.suspend(); } else { fm.resume(); }
        }
    }

    /// Program-exit cleanup: stop the DSP and drop the FM chip so the next
    /// program sees a power-on card. Parking the host's sink is separate —
    /// it is shared with every other card.
    /// The write-only stream state, for handing this card's programming to a
    /// new owner (or to real silicon — see `vsb`'s native/emulated lift).
    pub fn dsp_state(&self) -> DspState {
        DspState {
            rate: self.rate,
            bits: self.bits,
            stereo: self.stereo,
            signed: self.signed,
            single: self.single,
            block: self.block_param,
            speaker: self.speaker,
            playing: self.playing,
        }
    }

    pub fn reset_for_exit(&mut self) {
        self.playing = false;
        self.paused = false;
        self.stream_hold = false;
        self.out_len = 0;
        self.silence_until_ns = 0;
        self.cmd = None;
        self.opl = None; // next program gets a power-on-fresh FM chip
    }

    pub fn pending_pcm_irq(&self) -> u8 {
        self.irq_status & 0x03
    }

    pub fn mixer_index(&self) -> u8 {
        self.mixer_index
    }

    /// Restore the completion latches with the state sampled at handoff.
    pub fn restore_pcm_irq(&mut self, status: u8) {
        self.irq_status = status & 0x03;
        self.trigger_irq = 0;
        self.silence_until_ns = 0;
    }

    // ── PCM ──────────────────────────────────────────────────────────────

    /// Auto-init commit horizon: how far into the ring the mix may read.
    /// Frames past it stay silent — an unserviced ring keeps cycling and
    /// replays, exactly like the real card. Single-cycle commits the whole
    /// buffer up front.
    fn committed_end(&self) -> u64 {
        if self.single {
            if self.dma_auto_init { self.next_irq } else { self.buf_frames as u64 }
        } else {
            (self.blocks_acked * self.block_frames as u64 + self.buf_frames as u64)
                .max(self.next_irq)
        }
    }

    /// Which window of the guest's ring the next mix block needs, or `None`
    /// when the DSP contributes nothing (idle, hangover, or starved past the
    /// commit horizon). `first`/`last` are incremental DSP-frame positions
    /// calculated by the host; no current output rate is applied to historical
    /// output frames.
    ///
    /// The card cannot fetch this itself; see the module note. The host copies
    /// `source_frames` frames starting at `first`, wrapping at `buf_frames`,
    /// and passes the linear result to [`mix_dsp`](Self::mix_dsp).
    fn source_window(&self, first: u64, last: u64) -> Option<Window> {
        if !self.playing {
            return None; // idle or hangover: the pump's zeros are our silence
        }
        let channels = if self.stereo { 2u32 } else { 1 };
        let frame_bytes = (self.bits as u32 / 8) * channels;
        if frame_bytes == 0 || self.buf_frames == 0 {
            return None;
        }
        let end = (last + 1).min(self.committed_end());
        if first >= end {
            return None; // starved: leave the pump's silence
        }
        Some(Window {
            frame_bytes,
            buf_frames: self.buf_frames,
            first,
            end,
            source_frames: (end - first) as usize,
        })
    }

    /// Decode source frame `i` of a fetched window into canonical i16 stereo.
    /// The SB16 mode byte chooses signed or unsigned PCM at either width;
    /// legacy 8-bit commands are unsigned. Mono duplicates.
    fn frame(&self, src: &[u8], i: usize) -> (i16, i16) {
        let wide = self.bits == 16;
        let sw = if wide { 2usize } else { 1 };
        let stride = sw * if self.stereo { 2 } else { 1 };
        let at = |b: usize| -> i16 {
            if wide {
                let lo = *src.get(b).unwrap_or(&0) as u16;
                let hi = *src.get(b + 1).unwrap_or(&0) as u16;
                let sample = lo | (hi << 8);
                (sample ^ if self.signed { 0 } else { 0x8000 }) as i16
            } else {
                let silence = if self.signed { 0 } else { 128 };
                let sample = *src.get(b).unwrap_or(&silence);
                ((sample ^ if self.signed { 0 } else { 0x80 }) as i8 as i16) << 8
            }
        };
        let base = i * stride;
        if self.stereo {
            (at(base), at(base + sw))
        } else {
            let m = at(base);
            (m, m)
        }
    }

    /// Sum the DSP stream into `block`, resampling from the ring window the
    /// host fetched. `src` is `f.source_frames` frames starting at `f.first`,
    /// linear (the host already un-wrapped the ring).
    ///
    /// `position_q32` and `step_q32` are the host's incremental source phase;
    /// changing the output mix rate changes only future steps, never the
    /// interpretation of frames already produced.
    fn mix_dsp_gain(
        &self,
        mut position_q32: u64,
        step_q32: u64,
        src: &[u8],
        f: &Window,
        block: &mut [(i32, i32)],
        gain: (i32, i32),
    ) {
        let (gl, gr) = gain;
        for slot in block.iter_mut() {
            let s = position_q32 >> 32;
            if s >= f.end {
                break;
            }
            let (l, r) = self.frame(src, (s - f.first) as usize);
            slot.0 += (l as i32 * gl) >> 16;
            slot.1 += (r as i32 * gr) >> 16;
            position_q32 = position_q32.wrapping_add(step_q32);
        }
    }

    fn mix_dsp(&self, position_q32: u64, step_q32: u64, src: &[u8], f: &Window, block: &mut [(i32, i32)]) {
        self.mix_dsp_gain(position_q32, step_q32, src, f, block, self.mixer.voice_gain_q16());
    }

    fn mix_dsp_physical(&self, position_q32: u64, step_q32: u64, src: &[u8], f: &Window, block: &mut [(i32, i32)]) {
        self.mix_dsp_gain(position_q32, step_q32, src, f, block, self.mixer.voice_gain_q16_physical());
    }

    /// Sum the FM synth into `block` (no-op when silent).
    fn mix_fm_gain(&mut self, rate: u32, block: &mut [(i32, i32)], gain: (i32, i32)) {
        if let Some(o) = self.opl.as_mut()
            && o.mixing()
        {
            o.mix_into(rate, block, gain);
        }
    }

    pub fn mix_fm(&mut self, rate: u32, block: &mut [(i32, i32)]) {
        self.mix_fm_gain(rate, block, self.mixer.fm_gain_q16());
    }

    pub fn mix_fm_physical(&mut self, rate: u32, block: &mut [(i32, i32)]) {
        self.mix_fm_gain(rate, block, self.mixer.fm_gain_q16_physical());
    }

    // ── DMA-controller readback ──────────────────────────────────────────
    //
    // The card holds the play state a guest's 8237 reads reflect; the host
    // owns the controller itself (its byte-pointer flip-flop, its programmed
    // base address) and composes the two.

    /// Whether a transfer is running — the host's test for "serve live state".
    pub fn playing(&self) -> bool {
        self.playing
    }

    /// The last single-cycle transfer ran to terminal count.
    pub fn at_terminal_count(&self) -> bool {
        self.dma_tc
    }

    /// The guest read the active channel's count: it serviced the block
    /// (it computed where to refill). Extend the commit horizon so the mix
    /// may read the ring one full lap past this block.
    pub fn mark_block_serviced(&mut self) {
        if self.playing {
            self.blocks_acked = self.blocks_done;
        }
    }

    /// Live `(current_count, transfers_consumed)` derived from the play
    /// cursor, in the channel's own transfer units. The host adds `consumed`
    /// to the programmed base address for the address register.
    pub fn dma_cursor(&self) -> (u16, u16) {
        self.dma_cursor_at(self.cursor)
    }

    /// Continue an auto-init stream from the hardware 8237's current count.
    /// The block phase is recoverable when whole DSP blocks fit in the DMA ring.
    pub fn sync_auto_init_dma_count(&mut self, count: u16) -> Option<u64> {
        if !self.playing || self.single || !self.dma_auto_init {
            return None;
        }
        let channels = if self.stereo { 2 } else { 1 };
        let transfers = self.buf_frames * channels;
        let remaining = u32::from(count) + 1;
        let frame = transfers.checked_sub(remaining)? / channels;
        let position = u64::from((self.buf_frames + frame - self.dma_start_frame) % self.buf_frames);
        if self.buf_frames.is_multiple_of(self.block_frames) {
            self.cursor = position;
            self.blocks_done = position / u64::from(self.block_frames);
            self.blocks_acked = self.blocks_done;
            self.next_irq = (self.blocks_done + 1) * u64::from(self.block_frames);
            Some(position)
        } else {
            self.dma_start_frame = frame;
            self.cursor = 0;
            self.blocks_done = 0;
            self.blocks_acked = 0;
            self.next_irq = u64::from(self.block_frames);
            Some(0)
        }
    }

    /// [`dma_cursor`](Self::dma_cursor) for a caller-supplied cursor: the
    /// host's between-pump estimator extrapolates the play position and this
    /// converts it with the card's own geometry, so the modulo/units math
    /// lives in exactly one place.
    pub fn dma_cursor_at(&self, cursor: u64) -> (u16, u16) {
        let channels = if self.stereo { 2u64 } else { 1 };
        let total = (self.buf_frames as u64 * channels).max(1); // transfers
        let consumed = ((cursor + u64::from(self.dma_start_frame)) * channels) % total;
        let count = total.wrapping_sub(1).wrapping_sub(consumed) as u16;
        (count, consumed as u16)
    }

    /// The play cursor in session frames — monotonic while a transfer runs,
    /// reset by a DSP (re)start. The basis the host's estimator anchors on.
    pub fn cursor_frames(&self) -> u64 {
        self.cursor
    }

    /// Read-only DMA diagnostics: ring frames, completed blocks, serviced blocks.
    pub fn dma_progress(&self) -> (u32, u64, u64) {
        (self.buf_frames, self.blocks_done, self.blocks_acked)
    }

    /// A finite transfer must yield at this boundary before mixing its successor.
    pub fn single_boundary(&self) -> Option<u64> {
        (self.playing && self.single).then_some(self.next_irq)
    }

    /// The next block boundary in session frames. An estimate must never
    /// cross it: the boundary belongs to `advance_clock`, which raises the
    /// completion IRQ as it passes — a count that crossed first would show
    /// the guest a finished block whose interrupt hasn't happened.
    pub fn next_irq_frames(&self) -> u64 {
        self.next_irq
    }

    /// Read-and-clear the 8237 status-register TC bits this card latched.
    /// `high` selects the second controller's four channels.
    pub fn take_tc_status(&mut self, high: bool) -> u8 {
        let base = if high { 4 } else { 0 };
        let bits = (self.tc_status >> base) & 0x0F;
        self.tc_status &= !(0x0F << base);
        bits
    }
}

impl Default for Sb {
    fn default() -> Self {
        Self::new()
    }
}

/// Heap-construct the card. `Sb` carries the FM chip inline once created;
/// build it on the heap when the owner lives on a constrained stack.
pub fn new_boxed() -> Box<Sb> {
    Box::new(Sb::new())
}

#[cfg(test)]
mod tests {
    use super::{Sb, Start, Step};

    #[test]
    fn restored_completion_latches_clear_on_matching_dsp_reads() {
        let mut sb = Sb::new();
        sb.port_write(0x224, 0x82, 0);
        sb.restore_pcm_irq(0x03);
        assert_eq!(sb.port_read(0x225), 0x03);
        sb.port_read(0x22e);
        assert_eq!(sb.port_read(0x225), 0x02);
        sb.port_read(0x22f);
        assert_eq!(sb.port_read(0x225), 0);
    }

    #[test]
    fn native_handoff_continues_the_dma_ring_and_dsp_block() {
        use crate::dma::Request;
        let mut sb = Sb::new();
        sb.begin(Start { bits: 8, stereo: true, signed: false, single: false,
                         block_override: Some(255) }, 4096, true, 0);

        // The native 8237 has transferred 700 bytes, or 350 stereo frames.
        let position = sb.sync_auto_init_dma_count(4095 - 700).unwrap();
        assert_eq!(position, 350);
        assert_eq!(sb.dma_cursor(), (4095 - 700, 700));
        assert_eq!(sb.next_irq_frames(), 384);
        let mut block = [(0, 0); 1];
        let effect = sb.advance(Step::Mix {
            rate: 11025, position_q32: position << 32, step_q32: 1 << 32,
            block: &mut block, physical: true,
        }, None);
        assert_eq!(effect.dma, Some(Request::Read {
            offset: 700, bytes: 2, wrap_bytes: Some(4096),
        }));
        assert!(!sb.advance(Step::Clock { now: 1, produced: 383 }, None).irq);
        assert!(sb.advance(Step::Clock { now: 2, produced: 384 }, None).irq);
    }

    #[test]
    fn unity_pcm_preserves_the_cards_fm_to_pcm_balance() {
        let mut mixer = super::Mixer::new();
        assert_eq!(mixer.voice_gain_q16(), (65_536, 65_536));
        assert_eq!(mixer.fm_gain_q16(), (141_000, 141_000));
        mixer.write(0x30, 0xf0);
        let (pcm_left, pcm_right) = mixer.voice_gain_q16();
        let (fm_left, fm_right) = mixer.fm_gain_q16();
        assert_eq!(pcm_right, 65_536);
        assert_eq!(fm_right, 141_000);
        assert_eq!(fm_left, (i64::from(pcm_left) * 141_000 >> 16) as i32);
        assert_eq!(mixer.fm_gain_q16_physical(), mixer.fm_gain_q16());
    }

    #[test]
    fn advance_returns_a_wrapped_read_and_renders_only_supplied_frames() {
        use super::Step;
        use crate::dma::{Completion, Request};
        let mut sb = Sb::new();
        sb.begin(Start { bits: 16, stereo: false, signed: true, single: false,
                         block_override: Some(3) }, 8, false, 0);
        sb.blocks_acked = 1; // the driver has made the next ring lap available
        let mut block = [(0, 0); 3];
        // Start at the ring's final source frame and request three frames.
        fn step(block: &mut [(i32, i32)]) -> Step<'_> {
            Step::Mix { rate: 22050, position_q32: 3 << 32, step_q32: 1 << 32,
                        block, physical: false }
        }
        for _ in 0..2 {
            assert_eq!(sb.advance(step(&mut block), None).dma, Some(Request::Read {
                offset: 6, bytes: 6, wrap_bytes: Some(8),
            }));
            assert_eq!(block, [(0, 0); 3]);
            assert_eq!(sb.cursor_frames(), 0, "asking is not playback");
        }
        // A short completion supplies two whole frames plus a partial one.
        assert!(sb.advance(step(&mut block), Some(Completion::Read {
            bytes: &[0xFF, 0x7F, 0x00, 0x80, 0xFF], terminal_count: false,
        })).dma.is_none());
        assert!(block[0].0 > 0);
        assert!(block[1].0 < 0);
        assert_eq!(block[2], (0, 0), "partial samples must not become sound");
        assert_eq!(sb.cursor_frames(), 0, "rendering is independent of the device clock");
    }

    #[test]
    fn cyclic_dma_wraps_without_completing_a_long_single_dsp_block() {
        use crate::dma::Request;
        let mut sb = Sb::new();
        let start = Start { bits: 16, stereo: true, signed: true,
            single: true, block_override: Some(0xffff) };
        sb.begin(start, 1332 * 4, true, 0);
        assert_eq!(sb.single_boundary(), Some(32768));
        assert!(!sb.advance(Step::Clock { now: 60_000_000, produced: 1332 }, None).irq);
        assert!(sb.playing());
        assert_eq!(sb.take_tc_status(true), 1 << 1);
        assert!(!sb.advance(Step::Clock { now: 1_470_000_000, produced: 32767 }, None).irq);
        sb.take_tc_status(true);
        assert!(sb.advance(Step::Clock { now: 1_475_000_000, produced: 32768 }, None).irq);
        assert_eq!(sb.take_tc_status(true), 0, "DSP completion is not a DMA wrap");
        assert!(!sb.playing());
        assert!(!sb.at_terminal_count(), "looping DMA has already reloaded its count");
        assert_eq!(sb.dma_cursor(), (1063, 1600));
        // Restarting only the DSP retains the controller's 800-frame offset.
        sb.begin(start, 1332 * 4, true, 800);
        assert_eq!(sb.dma_cursor(), (1063, 1600));
        let mut block = [(0, 0); 1];
        assert_eq!(sb.advance(Step::Mix { rate: 44100, position_q32: 0,
            step_q32: 1 << 32, block: &mut block, physical: false }, None).dma,
            Some(Request::Read { offset: 3200, bytes: 4, wrap_bytes: Some(5328) }));
    }

    #[test]
    fn cyclic_short_probe_latches_dma_wrap_without_a_stopped_controller() {
        let mut sb = Sb::new();
        sb.begin(Start { bits: 8, stereo: false, signed: false,
            single: true, block_override: Some(0) }, 1, true, 0);
        assert!(sb.take_probe(1));
        assert_eq!(sb.take_tc_status(false), 1 << 1);
        assert!(!sb.at_terminal_count());
    }

    #[test]
    fn dsp_block_irq_does_not_imply_cyclic_dma_terminal_count() {
        let mut sb = Sb::new();
        sb.begin(Start { bits: 8, stereo: false, signed: false,
            single: false, block_override: Some(9) }, 100, true, 0);
        assert!(sb.advance(Step::Clock { now: 1, produced: 10 }, None).irq);
        assert_eq!(sb.take_tc_status(false), 0);
    }

    #[test]
    fn finite_dma_completes_from_consumed_samples_not_pump_time() {
        let mut sb = Sb::new();
        sb.begin(Start { bits: 8, stereo: false, signed: false, single: true,
            block_override: Some(879) }, 880, false, 0);
        assert!(!sb.advance(Step::Clock { now: 1_000_000_000, produced: 879 }, None).irq);
        assert!(sb.playing());
        assert!(sb.advance(Step::Clock { now: 1_000_000_000, produced: 880 }, None).irq);
        assert!(!sb.playing());
        assert!(sb.at_terminal_count());
    }

    fn sb16_command(sb: &mut Sb, command: u8) -> Start {
        sb16_command_mode(sb, command, 0x30)
    }

    fn sb16_command_mode(sb: &mut Sb, command: u8, mode: u8) -> Start {
        let dsp = sb.io_base + 0x0C;
        assert!(sb.port_write(dsp, command, 0).is_none());
        assert!(sb.port_write(dsp, mode, 0).is_none());
        assert!(sb.port_write(dsp, 0xFF, 0).is_none());
        sb.port_write(dsp, 0x03, 0).expect("SB16 start command did not complete")
    }

    #[test]
    fn sb16_dma_mode_controls_sample_signedness() {
        let mut sb = Sb::new();
        let unsigned16 = sb16_command_mode(&mut sb, 0xB0, 0x00);
        assert!(!unsigned16.signed);
        sb.begin(unsigned16, 8, false, 0);
        assert_eq!(sb.frame(&[0x00, 0x80], 0), (0, 0));
        assert_eq!(sb.frame(&[0x00, 0x00], 0), (i16::MIN, i16::MIN));
        assert_eq!(sb.frame(&[0xFF, 0xFF], 0), (i16::MAX, i16::MAX));
        assert!(!sb.dsp_state().signed);

        let signed16 = sb16_command_mode(&mut sb, 0xB0, 0x10);
        assert!(signed16.signed);
        sb.begin(signed16, 8, false, 0);
        assert_eq!(sb.frame(&[0x00, 0x00], 0), (0, 0));
        assert_eq!(sb.frame(&[0x00, 0x80], 0), (i16::MIN, i16::MIN));

        let signed8 = sb16_command_mode(&mut sb, 0xC0, 0x10);
        sb.begin(signed8, 8, false, 0);
        assert_eq!(sb.frame(&[0x00], 0), (0, 0));
        assert_eq!(sb.frame(&[0x80], 0), (i16::MIN, i16::MIN));

        let unsigned8 = sb16_command_mode(&mut sb, 0xC0, 0x00);
        sb.begin(unsigned8, 8, false, 0);
        assert_eq!(sb.frame(&[0x80], 0), (0, 0));
        assert_eq!(sb.frame(&[0x00], 0), (i16::MIN, i16::MIN));
    }

    #[test]
    fn sb16_auto_init_bit_is_independent_of_fifo_bit() {
        let mut sb = Sb::new();
        let hmi = sb16_command(&mut sb, 0xB4); // auto-init, FIFO disabled
        assert_eq!(hmi.bits, 16);
        assert!(!hmi.single, "HMI B4h must remain an auto-init stream");

        let fifo_single = sb16_command(&mut sb, 0xB2); // single-cycle, FIFO enabled
        assert!(fifo_single.single, "FIFO enable must not imply auto-init");

        let auto8 = sb16_command(&mut sb, 0xC4);
        assert_eq!(auto8.bits, 8);
        assert!(!auto8.single);
    }

    #[test]
    fn hmi_16_bit_pause_and_continue_preserve_the_stream() {
        let mut sb = Sb::new();
        let start = sb16_command(&mut sb, 0xB4);
        sb.begin(start, 4096, false, 0);
        assert!(sb.playing());

        let dsp = sb.io_base + 0x0C;
        sb.port_write(dsp, 0xD3, 1);
        assert!(sb.playing(), "speaker-off must not stop DMA");
        sb.port_write(dsp, 0xD8, 1);
        assert_eq!(sb.port_read(sb.io_base + 0x0A), 0x00);

        // DSP 4.xx keeps producing PCM while its legacy speaker-status flag
        // is off. Tomb's HMI driver starts its B4h stream before a later D1h.
        let fetch = sb.source_window(0, 0).expect("running stream must fetch");
        let mut mixed = [(0, 0)];
        sb.mix_dsp(
            0,
            1 << 32,
            &[0xFF, 0x7F, 0xFF, 0x7F],
            &fetch,
            &mut mixed,
        );
        assert_ne!(mixed[0], (0, 0), "D3h must not mute DSP 4.xx PCM");

        sb.port_write(dsp, 0xD5, 2);
        assert!(!sb.playing());
        sb.port_write(dsp, 0xD6, 3);
        assert!(sb.playing());

        sb.port_write(dsp, 0xD9, 4);
        assert!(!sb.playing());
        sb.port_write(dsp, 0xD6, 5);
        assert!(!sb.playing(), "continue must not resurrect an exited auto-init stream");
    }

    /// A DSP told to move fewer transfers than the 8237 was armed for must
    /// NOT produce a terminal count: the controller is still counting, and on
    /// real silicon its TC bit never latches. Regression test for a card that
    /// declared TC whenever its own block finished, which made the emulated SB
    /// the only one where the DSP finishing implies the controller finishing.
    /// Found on 86Box (8237 armed for 256 bytes, DSP told 1 -> count walked
    /// 00FF -> 00FE, no TC) while our card reported TC and a 0xFFFF count.
    #[test]
    fn dsp_stopping_short_of_the_dma_count_raises_no_terminal_count() {
        let short = {
            let mut sb = Sb::new();
            // 8237 armed for 256 bytes; DSP command carries length-1 = 0.
            sb.begin(Start { bits: 8, stereo: false, signed: false, single: true,
                             block_override: Some(0) }, 256, false, 0);
            assert!(sb.advance(Step::Clock { now: 1, produced: 1 }, None).irq);
            sb
        };
        assert!(!short.at_terminal_count(),
                "DSP stopped at {} of {} transfers; the 8237 has not underflowed",
                short.cursor, short.buf_frames);
        let mut short = short;
        assert_eq!(short.take_tc_status(false), 0);

        // The agreeing case — every real driver — still latches TC.
        let mut whole = Sb::new();
        whole.begin(Start { bits: 8, stereo: false, signed: false, single: true,
                            block_override: Some(255) }, 256, false, 0);
        whole.cursor = whole.block_frames as u64;
        whole.finish_single(1);
        assert!(whole.at_terminal_count(), "a full-length transfer must reach TC");
        assert_eq!(whole.take_tc_status(false) & 0x02, 0x02,
                   "and latch the status bit for its channel");
    }

    #[test]
    fn programmed_output_rate_is_limited_to_sb16_speed() {
        let mut sb = Sb::new();
        let dsp = sb.io_base + 0x0C;

        sb.port_write(dsp, 0x40, 0);
        sb.port_write(dsp, 0xFF, 0);
        assert_eq!(sb.rate, 44_100);

        sb.port_write(dsp, 0x41, 0);
        sb.port_write(dsp, 0xFF, 0);
        sb.port_write(dsp, 0xFF, 0);
        assert_eq!(sb.rate, 44_100);
    }

    #[test]
    fn block_completions_coalesce_until_dsp_ack() {
        let mut sb = Sb::new();
        sb.playing = true;
        sb.rate = 1_000;
        sb.buf_frames = 100;
        sb.block_frames = 10;
        sb.next_irq = 10;
        sb.single = false;
        sb.bits = 8;

        assert!(sb.advance(Step::Clock { now: 10, produced: 10 }, None).irq);
        assert_eq!(sb.irq_status & 0x01, 0x01);

        // A second completed block advances all accounting, but the DSP's
        // interrupt latch is still pending and therefore produces no new edge.
        assert!(!sb.advance(Step::Clock { now: 20, produced: 20 }, None).irq);
        assert_eq!(sb.blocks_done, 2);

        // Reading the 8-bit acknowledge port clears the latch. The following
        // completion is a fresh clear→pending transition and raises one edge.
        let ack_port = sb.io_base + 0x0E;
        let _ = sb.port_read(ack_port);
        assert_eq!(sb.irq_status & 0x01, 0);
        assert!(sb.advance(Step::Clock { now: 30, produced: 30 }, None).irq);
    }

    #[test]
    fn output_silence_completes_on_the_dsp_clock() {
        let mut sb = Sb::new();
        let dsp = sb.io_base + 0x0C;
        let start = 1_000_000u64;
        sb.port_write(dsp, 0x40, start);
        sb.port_write(dsp, 0xC4, start); // 16,666 samples/s
        sb.port_write(dsp, 0x80, start);
        sb.port_write(dsp, 0x10, start);
        sb.port_write(dsp, 0x00, start); // 17 silent samples
        let deadline = sb.clock_deadline().expect("silence completion alarm");
        assert!(deadline > start);
        assert!(!sb.poll_timed_irq(deadline - 1));
        assert!(sb.poll_timed_irq(deadline));
        assert_eq!(sb.clock_deadline(), None);
        sb.port_read(sb.io_base + 0x0E);
        // Reissue it to also exercise the ordinary mixer clock path.
        sb.port_write(dsp, 0x80, start);
        sb.port_write(dsp, 0x10, start);
        sb.port_write(dsp, 0x00, start);
        assert!(!sb.advance(Step::Clock { now: start + 500_000, produced: 0 }, None).irq);
        assert!(sb.advance(Step::Clock { now: start + 2_000_000, produced: 0 }, None).irq);
        assert_eq!(sb.irq_status & 1, 1);
        assert!(!sb.advance(Step::Clock { now: start + 3_000_000, produced: 0 }, None).irq);
        sb.port_read(sb.io_base + 0x0E);
        assert_eq!(sb.irq_status & 1, 0);
    }
}
