//! The machine's Sound Blaster: everything a card needs that is *not* the chip.
//!
//! The emulated chip itself is [`sound::sb::Sb`] — a passive state machine in
//! `//lib:sound` (DSP + CT1745 mixer + the OPL on the same card) that owns no
//! sample memory and reaches nothing. This file is the machine around it, and
//! it has a second job the GUS never had: the card is EITHER real silicon this
//! guest holds OR that software model — never both, never neither. That XOR is
//! [`SbDevice`], settled once in `configure_from_env` from the boot probe's
//! verdict, and every question below is answered by matching it rather than by
//! re-asking the platform. The two payloads carry disjoint state and disjoint
//! methods, so "is there a card?" is never a question a caller can forget to
//! ask: it cannot name the passthrough half without having matched it.
//!
//!  - **Passthrough** — a real card answers (QEMU `sb16`/`adlib` on metal): DSP
//!    traffic forwards to it, and the guest's DMA buffer is aliased onto the
//!    channel buffer the real 8237 transfers from (`maybe_remap` → `arm`;
//!    the guest's pages are re-mapped, not copied, so its own writes land
//!    where the card reads). No library card exists; this is the kernel
//!    driving real hardware and cannot be anything else.
//!
//!    Note what does NOT trap: the DSP window. `maybe_remap` runs off the
//!    guest's 8237 port writes, and the SB is never told an address, so the
//!    DSP ports are granted outright and cost no exits. Only the mixer strap
//!    pair stays supervised, because there the card's own truth is the wrong
//!    answer for this guest (see `trap_mask`) — and the whole window when the
//!    card sits at a base BLASTER did not declare, which needs translation.
//!
//!    Fidelity of the real card is the *backend's* job, not ours. QEMU's sb16
//!    never pulses the write-status busy bit and does not surface the E4h/E8h
//!    test register, and we used to synthesize both here; that made a
//!    second-rate real card look first-rate and hid the emulated path. 86Box
//!    is the reference for a real SB16 now, and QEMU runs the emulated card
//!    over HDA/AC97.
//!  - **Emulated** — no card answers (the hosted interpreter, or metal with no
//!    SB16): the library card runs the DSP command FSM and the play cursor,
//!    and this file supplies it with everything spatial and temporal — the
//!    clock, the vPIC line, the guest's DMA ring, the sink's pipe depth.
//!
//! The ring is the interesting one. The GUS files samples into its own DRAM
//! and mixes from memory it owns; the SB DSP streams the guest's DMA ring
//! straight to its DAC and owns nothing. So at mix time the card names the
//! window it needs ([`sound::sb::Sb::advance`]) and *we* move those bytes —
//! the guest's address space is ours to reach, never the card's.

use crate::Regs;
use crate::kernel::drivers::sb16::Sb16;
use crate::kernel::drivers::sb_guest::NativeSb;
use alloc::boxed::Box;
use super::*;


/// The GF1 output enters the machine mix at unity. Its per-voice ramps are the
/// card's volume controls, and the physical card has no guest-visible master
/// attenuation after them. This also matches 86Box's `gus_get_buffer`, which
/// adds the rendered GF1 buffer directly to the machine mix.
///
/// Do not normalize this from one program's music RMS. DOOM uses the GF1 as a
/// many-voice wavetable synth, while trackers such as FT2 upload an already
/// mixed stream and play it through one or two voices. A fixed attenuation
/// measured from the former made the latter quieter by 11.5 dB.

/// The General MIDI synth, level-matched the same way and for the same reason.
///
/// Measured exactly as `GUS_SCALE_Q16` was: DOOM E1M1, `sfx_volume 0` so the
/// capture is music alone, 40 s of steady playing from t=3 s, once with
/// `snd_musicdevice 5` (GUS) and once with `6` (MPU/General MIDI). GM came out
/// **2.27x above the GUS** (rms 1720 vs 757) — it plays the same `.PAT` bank,
/// but a GM sequence drives far more simultaneous voices than DMX's GUS player
/// does, and every voice here starts at the note's full velocity.
///
/// 17500/2.27: brings GM music onto the GUS's level, which is itself matched
/// to FM — so digital SFX keep one balance against music whichever of the
/// three devices a game selects. Re-measure with the same method if any
/// source's level changes.
///
/// Measure this *after* any change to sample addressing. The first attempt at
/// this constant was taken while the synth still ran the GF1's DRAM transform
/// over its flat pool: instruments aliased onto each other, which is both
/// audibly wrong and 2.7x louder, and calibrating against it baked the bug
/// into the level.
///
/// Doubled from the 7,700 GUS-matched value: WAV-measured against DOOM2, GM
/// music sat ~-6 dB under the digital SFX (RMS ~440 vs ~900) — a ratio
/// unchanged across the ROM-bank rework, i.e. long-standing, just unmasked
/// once the start delay and dropouts were fixed. Pending a dosemu
/// balance-comparison pass.
pub(super) const GM_SCALE_Q16: i32 = 15_400;

/// The PC speaker, level-matched to the same reference as the other two, but
/// *derived* rather than measured — and it can be, because a square wave's
/// level is known exactly rather than depending on what a game plays.
///
/// A square's rms equals its amplitude (crest factor 1), so a full-scale
/// square would sit at rms 32767 — 33 dB above the FM music that
/// `GUS_SCALE_Q16` above measured at rms 727, i.e. it would arrive as a
/// full-scale rail. Scaling so the amplitude *is* 727 puts a speaker tone at
/// the same rms as the other devices' music, which is the same balance rule
/// the GUS and GM constants follow: `727/32767 * 65536`.
///
/// Nothing plays over it in practice — a game that picks the speaker has no
/// other device — so this is about not startling anyone when a beep lands
/// during Sound Blaster audio, and about the constant being a decision with a
/// derivation rather than a knob someone turned until it sounded right.

/// One mix block plus trim headroom at the SB16 maximum of 16-bit stereo.
/// A temporarily reduced output rate can consume slightly more than one DSP
/// source frame per output frame.
const DSP_SCRATCH_BYTES: usize = 256 * 4;
// Allow the guest two ordinary 1 ms service opportunities to chain a buffer.
// Returning to the worker, rather than waiting here, leaves graphics runnable.
const DMA_REFILL_GRACE_NS: u64 = 2_000_000;

// The event loop cannot schedule a 156-us one-byte transfer while KVM runs
// guest-only code. Three TF retirements cross the usual DSP-write helper's
// epilogue and let its caller publish the probe result before completion;
// this also remains inside MONKEY2's narrow listen window.
const PROBE_DELAY_STEPS: u8 = 3;

/// What a DOS program was told its Sound Blaster is — the model's name for
/// [`sound::sb::Wiring`], which lives beside the card because both halves of
/// the XOR need it (the emulated card decodes these ports; the driver behind
/// a real one translates them).
pub use sound::sb::Wiring as Blaster;


/// This card is real silicon, XOR it is a software model — never both, and
/// never neither. Which one it is decides what the whole machine side of the
/// SB even *means*: there is no play cursor to interpolate on a real card
/// (the 8237 has a live count), and no DMA alias to build for an emulated one
/// (nothing pulls the bus). So the two sets of state and the two sets of
/// methods live on the two payloads, and a caller reaches either only by
/// matching — which is also what proves the other one is not there.
pub enum SbDevice {
    /// A physical card answers: the guest's DSP traffic is forwarded to it and
    /// its DMA buffer aliased onto the real channel. This thread HOLDS the
    /// machine's card for as long as this variant exists.
    Native {
        /// The driver holding the silicon on this guest's behalf.
        pt: NativeSb,
        /// The library card, kept in lockstep with the silicon: every DSP
        /// write the guest makes goes through it on the way to the hardware.
        ///
        /// Not a second card — the XOR still holds, and this one drives
        /// nothing. It is the only record of what the silicon was TOLD,
        /// because a DSP will not say: rate, block size, transfer format and
        /// speaker are all write-only. Without it, a card that changes hands
        /// could only be restarted from scratch; with it, `drop_to_facade`
        /// hands over a model that already knows the stream, and the driver's
        /// `adopt` programs a fresh card into exactly the state its guest
        /// believes it is in.
        ///
        /// This is what the 8237 shadow already does for the DMA half — the
        /// virtual controller captures every channel program, so a resume can
        /// replay it. The DSP half was the missing piece: it holds the *rate*,
        /// which the 8237 has no idea about.
        shadow: Box<EmulatedSb>,
    },
    /// No card answers: `//lib:sound`'s passive card runs, and this file feeds
    /// it the clock, the interrupt line, the guest ring and the pipe depth.
    ///
    /// Boxed: the software card carries the whole DSP/mixer/OPL model plus a
    /// mixer scratch block and is ~950 bytes against the passthrough arm's 60,
    /// so inline it would set the size of every `SbDevice` — and of the
    /// `PcMachine` holding one — for the benefit of one variant.
    Emulated(Box<EmulatedSb>),
}

impl SbDevice {
    /// Snapshot the silicon into the model and release it — the SB's
    /// `save_from_hardware`, except that nothing is read back off the card
    /// because nothing can be: the shadow already knows, having watched every
    /// DSP write go past.
    ///
    /// The card is quiesced on the way out (DSP reset, its channels masked) so
    /// it is handed over idle rather than mid-transfer. The guest keeps
    /// playing into the model, which resumes from exactly the rate, block size
    /// and format the guest last programmed.
    fn drop_to_facade<A: crate::Core>(
        self,
        machine: &mut A,
        b: &Blaster,
        vpic: &mut IrqLines,
    ) -> (Self, Option<Sb16>) {
        match self {
            Self::Emulated(emu) => (Self::Emulated(emu), None),
            Self::Native { mut pt, mut shadow } => {
                pt.park_fm(machine, shadow.core.fm_registers());
                shadow.core.set_native_fm(false);
                let (count, irq) = pt.relinquish(machine, b, shadow.dma_channel);
                let pending = match irq {
                    Some((0, _)) => {
                        vpic.clear_request(b.irq);
                        0
                    }
                    Some((status, unrelayed)) => {
                        if unrelayed != 0 { vpic.raise(b.irq); }
                        status
                    }
                    None => u8::from(vpic.is_requested(b.irq)),
                };
                shadow.core.restore_pcm_irq(pending);
                shadow.probe_steps = 0;
                if let Some(count) = count
                    && let Some(position) = shadow.core.sync_auto_init_dma_count(count)
                {
                    shadow.mix_pos_q32 = position << 32;
                }
                shadow.bind_current_dma(machine);
                (Self::Emulated(shadow), Some(pt.into_card()))
            }
        }
    }

    /// Make a card this thread has just been handed authoritative, programmed
    /// into the model's state — the SB's `restore_to_hardware`.
    ///
    /// Order matters and is the card's, not ours: reset clears the DSP, then
    /// the speaker and the stream parameters, then the start command last,
    /// because on a real DSP the start command is what latches the format and
    /// begins the transfer. The caller then re-arms the real controller from
    /// the programming retained by the virtual 8237.
    fn present<A: crate::Core>(
        self, machine: &mut A, card: Sb16, vpic: &mut IrqLines, irq: u8,
    ) -> Self {
        let Self::Emulated(mut shadow) = self else {
            panic!("SB already owns the card");
        };
        shadow.unbind_dma(machine);
        let trigger = shadow.core.take_trigger();
        let timed = shadow.core.poll_timed_irq(machine.now());
        if trigger || timed { vpic.raise(irq); }
        let pending = shadow.core.pending_pcm_irq();
        shadow.core.restore_pcm_irq(0);
        // The model is the only record of what this guest thinks it programmed
        // (a DSP is write-only), so hand that state to the driver and let it
        // put the silicon there.
        let st = shadow.core.dsp_state();
        let mut pt = NativeSb::adopt(machine, card, st, shadow.core.mixer_index(), pending);
        pt.restore_fm(machine, shadow.core.fm_registers());
        shadow.core.set_native_fm(true);
        Self::Native { pt, shadow }
    }
}



/// The machine side of the EMULATED card: `//lib:sound`'s passive chip plus
/// the two things a passive chip cannot own — a between-pump position
/// estimate, and somewhere to land the guest's ring bytes.
pub(super) type DmaCopy<'a> = &'a mut dyn FnMut(usize, &mut [u8]);

pub struct EmulatedSb {
    /// The library card: DSP register file + command FSM, CT1745 mixer, OPL.
    core: sound::sb::Sb,
    /// Guest address belongs to the machine, never the card model.
    dma_base: u32,
    dma_len: u32,
    dma_channel: usize,
    dma_count_gen: u32,
    #[cfg(test)]
    test_dma_image: alloc::vec::Vec<u8>,
    dma_binding: Option<crate::kernel::drivers::isa_dma::Binding>,
    /// Incremental DSP source position in Q32.32 frames. The output mix rate
    /// may change to regulate physical pipe depth, so reconstructing this from
    /// an absolute output frame and the latest rate would warp its history.
    mix_pos_q32: u64,
    /// Between-pump DMA-cursor estimator. The card's cursor advances at CPU
    /// pump boundaries — a MOD player that polls the
    /// 8237 count to find the play position (Pinball Fantasies) sees it
    /// frozen, then leaping ~512 transfers, and its coherency loop never
    /// converges. Count reads instead extrapolate from the last pump on the
    /// guest's fine clock (`now`): `est_frames` + elapsed·`est_slope`,
    /// where the slope is measured pump-over-pump from the producer clock
    /// itself (frames per nanosecond in Q32, EWMA-smoothed). Clamped to `est_cap` (nothing past what the
    /// sink was handed, never across an un-raised block IRQ) and monotonic
    /// via `est_served` (a pump reconciling behind the estimate holds, never
    /// rewinds).
    est_frames: u64,
    est_ns: u64,
    est_cap: u64,
    est_slope: u64,
    est_served: u64,
    /// A sub-millisecond DMA completion must not interrupt at the boundary
    /// immediately after its final DSP OUT. Real hardware needs time to move
    /// the byte; a few retired guest instructions preserve that ordering
    /// while still meeting old drivers' very short probe windows.
    probe_steps: u8,
    /// Nonblocking IRQ handoff: retain the unrendered span briefly so the
    /// guest can chain its next single-cycle buffer. An unchained effect must
    /// not hold the other sources indefinitely.
    refill_until: u64,
    refill_phase: u64,
    refill_rate: u32,
    /// Linearized guest DMA window for the software mixer. The emulated SB16
    /// is capped at the canonical mix rate, so one 128-frame 16-bit stereo
    /// block is the strict maximum. Audio mixing therefore never allocates.
    dsp_scratch: [u8; DSP_SCRATCH_BYTES],
}

/// The machine's Sound Blaster: what the guest was told, and the one device
/// that answers for it.
pub struct SoundBlaster {
    /// What the guest believes. Read by both devices; owned by neither.
    pub blaster: Blaster,
    /// Real silicon or software model — see [`SbDevice`]. Public because the
    /// mixer and the I/O policy legitimately need to know *which*, and the
    /// match that tells them also hands them the right receiver.
    pub device: SbDevice,
}


impl EmulatedSb {
    fn new() -> Box<Self> {
        Box::new(Self {
            core: sound::sb::Sb::new(),
            dma_base: 0,
            dma_len: 0,
            dma_channel: usize::MAX, dma_count_gen: 0,
            #[cfg(test)]
            test_dma_image: alloc::vec::Vec::new(),
            dma_binding: None,
            mix_pos_q32: 0,
            est_frames: 0, est_ns: 0, est_cap: 0, est_slope: 0, est_served: 0,
            probe_steps: 0, refill_until: 0, refill_phase: 0, refill_rate: 0,
            dsp_scratch: [0; DSP_SCRATCH_BYTES],
        })
    }
}

impl SoundBlaster {
    /// Complete the guest IRQ acknowledgement on a passed-through card.
    pub fn acknowledge_irq<A: crate::Core>(&self, machine: &mut A, irq: u8) {
        if irq == self.blaster.irq && let SbDevice::Native { pt, .. } = &self.device {
            machine.isa_unmask_irq(pt.card.irq);
        }
    }

    /// Defaults: A220 I7 D1 H5 (guest sees SB IRQ 7; the host chip stays
    /// on its real line and the IRQ relay maps host→guest, so the two are
    /// intentionally decoupled). Overridden by the guest's `BLASTER=` env.
    ///
    /// Starts emulated: whether this thread gets the physical card is decided
    /// in `configure_from_env`, from what the boot probe found.
    pub fn new() -> Self {
        Self {
            blaster: Blaster { io_base: 0x220, irq: 7, dma8: 1, dma16: 5 },
            device: SbDevice::Emulated(EmulatedSb::new()),
        }
    }

    pub(super) fn clock_deadline(&self) -> Option<u64> {
        match &self.device { SbDevice::Emulated(sb) => sb.core.clock_deadline(), _ => None }
    }
    pub(super) fn needs_irq_service(&self) -> bool {
        matches!(&self.device, SbDevice::Emulated(sb) if sb.core.playing())
    }
    pub fn physical(&self) -> Option<&Sb16> {
        match &self.device {
            SbDevice::Native { pt, .. } => Some(pt.card()),
            SbDevice::Emulated(_) => None,
        }
    }

    pub(crate) fn dump_state(&self) {
        if let SbDevice::Emulated(sb) = &self.device {
            let state = sb.core.dsp_state();
            let (ring, done, serviced) = sb.core.dma_progress();
            crate::compact_dbg_println!(
                "[SBSTATE] rate={} bits={} stereo={} single={} block={} playing={} ring={} cursor={} produced={} next_irq={} done={} serviced={} dma={:08X} channel={} gen={} refill_until={}",
                state.rate, state.bits, state.stereo, state.single, state.block, state.playing,
                ring, sb.core.cursor_frames(), sb.mix_pos_q32 >> 32,
                sb.core.next_irq_frames(), done, serviced, sb.dma_base,
                sb.dma_channel, sb.dma_count_gen, sb.refill_until,
            );
        }
    }

    pub fn set_physical_master<A: crate::Core>(&self, machine: &mut A, raw: u8) -> bool {
        match &self.device {
            SbDevice::Native { pt, .. } => {
                pt.set_master(machine, raw);
                true
            }
            SbDevice::Emulated(_) => false,
        }
    }

    pub fn set_physical_source<A: crate::Core>(&self, machine: &mut A,
        source: crate::kernel::osd::SbSource, level: u8) -> bool {
        match &self.device {
            SbDevice::Native { pt, .. } => {
                pt.set_source(machine, source, level);
                true
            }
            SbDevice::Emulated(_) => false,
        }
    }

    /// Release any SB-DMA binding this thread holds — exec/exit cleanup.
    /// The per-channel buffers are permanent; this just detaches the guest
    /// alias and clears the re-arm cursor so a reused `SoundBlaster` can't
    /// dangle. Also resets the SB DSP and masks the host SB channels so
    /// the next program sees a clean card — without this, OMF re-launch
    /// from a launcher inherits OMF1's mid-playback DSP / armed-8237
    /// state and OMF2's sound-init probe falls into a "wait for the card
    /// to settle" timeout branch (526 `INT 21 AH=2C` calls in the hang
    /// trace). Idempotent.
    pub fn release_dma_pool<A: crate::Core>(&mut self, machine: &mut A, _regs: &mut Regs) {
        let Self { blaster, device } = self;
        match device {
            SbDevice::Emulated(emu) => {
                emu.unbind_dma(machine);
                emu.core.reset_for_exit();
            }
            SbDevice::Native { pt, shadow } => {
                pt.park_fm(machine, shadow.core.fm_registers());
                pt.release(machine, blaster);
                shadow.core.reset_for_exit();
            }
        }
    }

    /// Take the machine's card: this thread's SB stops being a model and
    /// becomes the silicon, programmed into the state the model was in.
    ///
    /// The mirror of `VgaAdapter::present`, and for the same reason — the guest
    /// must not be able to tell that its card changed identity underneath it.
    pub fn adopt_card<A: crate::Core>(
        &mut self, machine: &mut A, dma: &mut Dma8237, vpic: &mut IrqLines, card: Sb16,
    ) {
        let dev = core::mem::replace(&mut self.device, SbDevice::Emulated(EmulatedSb::new()));
        self.device = dev.present(machine, card, vpic, self.blaster.irq);
        self.maybe_remap(machine, dma);
        machine.write::<u8>(
            crate::kernel::dos::dos_dll_data_addr(core::mem::offset_of!(dos_abi::DosDllData, native_sb)),
            1,
        );
    }

    /// Give the card up: snapshot it into the model and hand the silicon on.
    /// The mirror of `VgaAdapter::drop_to_facade`. `None` if this thread never had
    /// it, which is every thread on a machine without a card.
    pub fn release_card<A: crate::Core>(&mut self, machine: &mut A, vpic: &mut IrqLines) -> Option<Sb16> {
        let Self { blaster, device } = self;
        let dev = core::mem::replace(device, SbDevice::Emulated(EmulatedSb::new()));
        let (dev, card) = dev.drop_to_facade(machine, blaster, vpic);
        *device = dev;
        machine.write::<u8>(
            crate::kernel::dos::dos_dll_data_addr(core::mem::offset_of!(dos_abi::DosDllData, native_sb)),
            0,
        );
        card
    }

    /// SB ports this card decodes — the dispatch guard for both devices: the
    /// DSP/mixer block `[io_base, io_base+0x10)` and the OPL2/3 FM window
    /// 0x388-0x38B. BLASTER's declaration, so it is the same question whether
    /// the answer will come from silicon or from the library card.
    pub fn owns(&self, p: u16) -> bool {
        let b = &self.blaster;
        (p >= b.io_base && p < b.io_base + 0x10) || matches!(p, 0x388..=0x38B)
    }

    /// Retire a few guest instructions before a tiny DMA transfer may complete.
    /// Whether pending IRQ injection must wait for the probe delay to retire.
    pub fn probe_is_stepping(&self) -> bool {
        matches!(&self.device, SbDevice::Emulated(emu) if emu.probe_steps != 0)
    }

    /// Guest instructions the probe delay still needs to retire.
    pub fn probe_steps(&self) -> u8 {
        match &self.device { SbDevice::Emulated(emu) => emu.probe_steps, _ => 0 }
    }

    /// The probe delay's instructions retired (counted by the TF owner,
    /// DOS.DLL): the tiny transfer may complete.
    pub fn finish_probe_delay(&mut self) {
        if let SbDevice::Emulated(emu) = &mut self.device {
            emu.probe_steps = 0;
        }
    }

    /// Read an SB DSP/mixer/OPL port.
    pub fn sb_read<A: crate::Core>(&mut self, machine: &mut A, p: u16) -> u8 {
        let Self { blaster, device } = self;
        match device {
            SbDevice::Emulated(emu) => emu.core.port_read(p),
            SbDevice::Native { pt, .. } => pt.read(machine, blaster, p),
        }
    }

    /// Resident FM status reads need no architecture calls or allocation.
    /// Hardware-backed cards retain their ordinary port path.
    pub fn fm_status(&mut self, port: u16) -> Option<u8> {
        if !(0x388..=0x38b).contains(&port) { return None; }
        match &mut self.device {
            SbDevice::Emulated(emu) => Some(emu.core.port_read(port)),
            SbDevice::Native { .. } => None,
        }
    }

    /// Write an SB DSP/mixer/OPL port.
    pub fn sb_write<A: crate::Core>(&mut self, machine: &mut A, dma: &Dma8237, p: u16, val: u8) {
        let Self { blaster, device } = self;
        match device {
            SbDevice::Emulated(emu) => {
                if emu.program(dma, blaster, p, val, machine.now()) {
                    emu.bind_current_dma(machine);
                }
            }
            SbDevice::Native { pt, shadow } => {
                // Lockstep first: the model sees what the guest wrote, whether
                // or not the byte reaches silicon below (a strap write does
                // not). It decodes into the same fields the emulated card
                // uses, so the driver never has to know what a time constant
                // or a block size means.
                // Only the native driver owns the guest DMA mapping here.
                // Mapping the software ring would detach the physical 8237
                // from the pages the guest is refilling.
                shadow.program(dma, blaster, pt.fm_shadow_port(blaster, p), val, machine.now());
                pt.write(machine, blaster, p, val)
            }
        }
    }

    /// DMA-port read. Two distinct sources of truth, never conflated:
    ///
    ///  - **armed SB channel, count register** → the live current-count of
    ///    whichever chip is actually pacing the transfer: the real 8237 under
    ///    passthrough, the card's own play cursor when emulated. Both
    ///    decrement during playback and underflow to 0xFFFF at terminal count
    ///    — exactly the real-hw semantics Dune2's `0x4D8` ISR expects.
    ///  - **everything else** (not-yet-armed = programming snapshot,
    ///    non-SB channels, addr/page/status) → `Dma8237::io_read`, i.e.
    ///    the captured guest programming.
    pub fn dma_read<A: crate::Core>(&mut self, machine: &mut A, dma: &mut Dma8237, port: u16) -> u8 {
        let Self { blaster, device } = self;
        // Channel-data ports only: DMA1 0x00..=0x07 (addr/count pairs for
        // chan 0..3), DMA2 0xC0..=0xCF (addr/count pairs for chan 4..7,
        // 4-byte stride per channel due to 16-bit alignment). Control
        // registers (0x08..=0x0F status/mask/etc., 0xD0..=0xDF for DMA2)
        // and page-register ports don't index into ch[] — route them to
        // io_read for the captured/synthetic control state. Without the
        // upper bound, port 0xD0 produced chan=8 and panicked on ch[8].
        let (is_cnt, chan, hi_ctrl) = if port <= 0x07 {
            (port & 1 == 1, (port >> 1) as usize, false)
        } else if (0xC0..=0xCF).contains(&port) {
            let r = (port - 0xC0) >> 1;
            (r & 1 == 1, 4 + (r >> 1) as usize, true)
        } else {
            // Emulated card: the controller status register carries the TC
            // bits the card latched (bits 0-3, one per channel); reading
            // clears them — real-8237 semantics completion pollers rely on.
            // Passthrough continues to the shadow/real chip.
            return match device {
                SbDevice::Emulated(emu) if port == 0x08 || port == 0xD0 =>
                    emu.core.take_tc_status(port == 0xD0),
                SbDevice::Native { pt, .. } if port == 0x08 || port == 0xD0 =>
                    pt.tc_status(machine, port == 0xD0),
                _ => dma.io_read(machine, port),
            };
        };
        match device {
            SbDevice::Emulated(emu) => emu.dma_read(machine.now(), dma, blaster, is_cnt, chan, hi_ctrl),
            SbDevice::Native { pt, .. } => native_dma_read(pt, machine, dma, blaster, port, is_cnt, chan, hi_ctrl),
        }
    }

    /// Nonblocking port handlers may use the same emulated DMA counter and
    /// byte-pointer state as ordinary I/O. Native cards and other channels
    /// retain the normal path; only count reads and flip-flop clears qualify.
    pub fn dma_poll(&mut self, dma: &mut Dma8237, port: u16, write: Option<u8>, now: u64) -> Option<u8> {
        let SbDevice::Emulated(emu) = &mut self.device else { return None };
        if let Some(value) = write {
            if !matches!(port, 0x0c | 0xd8) { return None; }
            dma.io_write(port, value);
            return Some(0);
        }
        let (channel, high) = match port {
            1 | 3 | 5 | 7 => ((port / 2) as usize, false),
            0xc2 | 0xc6 | 0xca | 0xce => (4 + ((port - 0xc0) / 4) as usize, true),
            _ => return None,
        };
        if channel != self.blaster.dma8 as usize && channel != self.blaster.dma16 as usize {
            return None;
        }
        Some(emu.dma_read(now, dma, &self.blaster, true, channel, high))
    }

    /// Called after every virtual-8237 write. Only a real card needs anything
    /// here: emulated, the virtual-8237 `prog` is already captured (io_write)
    /// and we read the guest ring for the card at playback — there is no chip
    /// to program and no buffer to alias.
    pub fn maybe_remap<A: crate::Core>(&mut self, machine: &mut A, dma: &mut Dma8237) {
        let Self { blaster: b, device } = self;
        let SbDevice::Native { pt, .. } = device else { return };
        // SB uses exactly its BLASTER D (8-bit) or H (16-bit) channel.
        let c8 = b.dma8 as usize;
        let c16 = b.dma16 as usize;
        // Armed = unmasked. NOT `count != 0`: the 8237 count register holds
        // transfers MINUS ONE, so 0 is a legal one-transfer block — exactly
        // what a driver's minimal DMA-wiring probe arms (MONKEY2's
        // SOUNBLAS.IMS). Treating it as idle left the real chip unprogrammed,
        // so the probe's completion IRQ never came and the driver gave up
        // with "Unable to initialize SoundDriver". "Has the guest armed this
        // *since we last acted*" is `count_gen` below, not the count value.
        let armed8 = c8 < 4 && !dma.ch[c8].masked;
        let armed16 = (5..8).contains(&c16) && !dma.ch[c16].masked;
        let (chan, is16, host) = if armed16 {
                (c16, true, pt.card().dma16.unwrap_or(0xFF) as usize)
            } else if armed8 {
                (c8, false, pt.card().dma8 as usize)
            } else {
                // Idle/masked — keep the binding (reused next block).
                return;
            };

        // Act only when the guest (re)armed this channel: it bumped
        // count_gen since we last acted. The per-block re-arm signal
        // regardless of whether the driver masks (single-cycle rewrites
        // count every block; auto-init writes it once).
        if !pt.take_rearm(chan, dma.count_gen[chan]) { return; }

        let p = dma.ch[chan].prog;
        let (gpa, len) = chan_gpa_len(&p, is16);
        if pt.arm(machine, chan, host, is16, gpa, len, p.mode) {
            dma.ch[chan].armed = true;
        }
    }

    /// Release this task's channel binding before another task uses the pool.
    pub fn sb_suspend<A: crate::Core>(&mut self, machine: &mut A) {
        match &mut self.device {
            SbDevice::Emulated(emu) => emu.unbind_dma(machine),
            SbDevice::Native { pt, .. } => pt.suspend(machine),
        }
    }

    /// Task switched back to the foreground: re-materialize the binding.
    pub fn sb_resume<A: crate::Core>(&mut self, machine: &mut A, dma: &mut Dma8237) {
        if let SbDevice::Emulated(emu) = &mut self.device {
            emu.bind_current_dma(machine);
            return;
        }
        let SbDevice::Native { pt, .. } = &mut self.device else { return };
        if !pt.suspended() { return; }
        pt.clear_suspended();
        // The virtual controller kept this guest's channel programming across
        // the switch; replay it so the alias and the real chip come back.
        for chan in 0..8 {
            if !dma.ch[chan].armed { continue; }
            let is16 = chan >= 4;
            let host = if is16 { pt.card().dma16.unwrap_or(0xFF) } else { pt.card().dma8 } as usize;
            let p = dma.ch[chan].prog;
            let (gpa, len) = chan_gpa_len(&p, is16);
            pt.arm(machine, chan, host, is16, gpa, len, p.mode);
        }
    }

    /// Apply this thread's `BLASTER=Axxx Iy Dz Hw …` env string: what the
    /// GUEST believes its card to be. Unknown or missing tokens leave the SB16
    /// defaults. `env` is the raw DOS environment block (NUL-separated
    /// `KEY=VAL`, double-NUL terminated).
    ///
    /// Which device answers is NOT decided here. That is ownership of the
    /// machine's one card, and it moves on the thread path
    /// ([`adopt_card`](Self::adopt_card)/[`release_card`](Self::release_card))
    /// beside the display, not from a program's environment block — this used
    /// to mint a fresh copy of the physical card out of frozen platform facts
    /// on every exec, so two threads could each believe they had it.
    pub fn configure_from_env(&mut self, env: &[u8]) {
        if let Some(val) = env_var(env, b"BLASTER") {
            for tok in val.split(|&b| b == b' ').filter(|t| !t.is_empty()) {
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
        // The emulated card decodes against the base and reports the IRQ/DMA
        // numbers back through its mixer configuration registers. A real card
        // reports its own straps and the machine translates instead.
        if let SbDevice::Emulated(emu) = &mut self.device {
            let b = &self.blaster;
            emu.core.set_wiring(b.io_base, b.irq, b.dma8, b.dma16);
        }
    }
}


// ── The emulated card's machine side ────────────────────────────────────────
//
// The library card runs the DSP register file and command FSM; everything
// here supplies it with what a passive card cannot have — the clock, the
// interrupt line, the guest's DMA ring, and the sink's pipe depth. None of it
// is reachable without matching `SbDevice::Emulated`, which is the point:
// there is no play cursor to interpolate and no ring to fetch when a real
// card is doing the transferring.

impl EmulatedSb {
    /// Emulated DSP/mixer/FM port write. The card decodes; when it decodes a
    /// start-playback command it hands it back, because only we can read the
    /// guest's DMA controller for the ring that command refers to.
    fn program(&mut self, dma: &Dma8237, b: &Blaster, p: u16, val: u8, now: u64) -> bool {
        let Some(start) = self.core.port_write(p, val, now) else { return false };
        let is16 = start.bits == 16;
        let chan = if is16 { b.dma16 } else { b.dma8 } as usize;
        if chan >= dma.ch.len() {
            return false; // BLASTER declared a channel that does not exist
        }
        let prog = dma.ch[chan].prog;
        let (gpa, len) = chan_gpa_len(&prog, is16);
        // A DSP restart does not reload the 8237. Its pointer survives until
        // the guest actually reprograms that DMA channel.
        let same_dma = self.dma_channel == chan && self.dma_count_gen == dma.count_gen[chan]
            && self.dma_base == gpa;
        let offset_bytes = if same_dma {
            u32::from(self.core.dma_cursor().1) * if is16 { 2 } else { 1 }
        } else { 0 };
        let frame_bytes = u32::from(start.bits / 8) * if start.stereo { 2 } else { 1 };
        self.dma_base = gpa;
        self.dma_len = len;
        self.dma_channel = chan;
        self.dma_count_gen = dma.count_gen[chan];
        self.core.begin(start, len, prog.mode & 0x10 != 0, offset_bytes / frame_bytes.max(1));
        // Count reads in the IRQ handler can precede the next mixer pass.
        // Reset their estimator with the new DSP epoch immediately.
        self.take_restart();
        self.probe_steps = if self.core.short_probe_active() {
            PROBE_DELAY_STEPS
        } else {
            0
        };
        if super::PORT_TRACE {
            crate::compact_dbg_println!(
                "[dsp] start bits={} single={} gpa={:08X} len={} chan={}",
                start.bits, start.single, gpa, len, chan
            );
        }
        true
    }

    fn bind_current_dma<A: crate::Core>(&mut self, machine: &mut A) {
        if self.core.playing() && !self.core.short_probe_active() && self.dma_base >= 0x1000 {
            self.bind_dma(machine, self.dma_channel, self.dma_base, self.dma_len);
        }
    }

    /// Deliver a latched 0xF2/0xF3 trigger-IRQ (the BLASTER IRQ probe). A
    /// real card answers within microseconds; the next slice is well inside
    /// any probe's poll window.
    pub fn deliver_trigger_irq(&mut self, vpic: &mut IrqLines, irq: u8) {
        if self.core.take_trigger() && !vpic.is_requested(irq) {
            vpic.raise(irq);
        }
    }

    /// Complete a single-cycle transfer too short for the pump clock to see
    /// (see the card's `take_probe`), on the slice alongside 0xF2's latched
    /// trigger IRQ.
    pub fn deliver_probe_irq(
        &mut self,
        now_ns: u64,
        vpic: &mut IrqLines,
        irq: u8,
    ) {
        let timed = self.core.poll_timed_irq(now_ns);
        let probe = self.probe_steps == 0 && self.core.take_probe(now_ns);
        if (timed || probe) && !vpic.is_requested(irq) {
            vpic.raise(irq);
        }
    }

    /// Reset the incremental producer phase when DSP playback restarts.
    pub fn take_restart(&mut self) -> bool {
        if !self.core.take_restart() {
            return false;
        }
        self.mix_pos_q32 = if self.refill_until != 0 && self.refill_rate == self.core.rate() {
            self.refill_phase
        } else { 0 };
        self.refill_until = 0;
        self.est_frames = 0;
        self.est_ns = 0;
        self.est_cap = 0;
        self.est_served = 0;
        true
    }

    fn bind_dma<A: crate::Core>(&mut self, machine: &mut A, channel: usize, gpa: u32, len: u32) {
        if self.dma_binding.as_ref().is_some_and(|binding| binding.matches(channel, gpa as usize, len as usize)) {
            return;
        }
        self.unbind_dma(machine);
        self.dma_binding = crate::kernel::drivers::isa_dma::Binding::new(machine, channel, gpa as usize, len as usize);
    }
    fn unbind_dma<A: crate::Core>(&mut self, machine: &mut A) {
        if let Some(binding) = self.dma_binding.take() { binding.unbind(machine); }
    }

    pub(super) fn mix_limit(&mut self, now: u64, rate: u32, requested: usize, can_defer: bool) -> usize {
        self.take_restart();
        if self.refill_until != 0 {
            if now < self.refill_until || can_defer { return 0; }
            self.refill_until = 0;
        }
        let Some(end) = self.core.single_boundary() else { return requested };
        let step = (u64::from(self.core.rate().max(1)) << 32) / u64::from(rate.max(1));
        ((end << 32).saturating_sub(self.mix_pos_q32).div_ceil(step.max(1)) as usize)
            .min(requested)
    }

    pub(super) fn mix_resident(
        &mut self, rate: u32, block: &mut [(i32, i32)], physical_sb: bool,
        mut copy: Option<DmaCopy<'_>>,
    ) {
        let step_q32 = ((u64::from(self.core.rate().max(1))) << 32)
            / u64::from(rate.max(1));
        let start_q32 = self.mix_pos_q32;
        let step = sound::sb::Step::Mix {
            rate, position_q32: start_q32, step_q32, block, physical: physical_sb,
        };
        let request = match self.core.advance(step, None).dma {
            Some(sound::dma::Request::Read { offset, bytes, wrap_bytes }) => Some((offset, bytes, wrap_bytes)),
            _ => None,
        };
        if let Some((offset, bytes, wrap_bytes)) = request {
            let Some(scratch) = self.dsp_scratch.get_mut(..bytes) else {
                self.core.advance(sound::sb::Step::Mix {
                    rate, position_q32: start_q32, step_q32, block, physical: physical_sb,
                }, Some(sound::dma::Completion::Read { bytes: &[], terminal_count: false }));
                return;
            };
            let ring = wrap_bytes.expect("SB source is cyclic");
            let mut copied = 0;
            while copied < bytes {
                let pos = (offset + copied) % ring;
                let run = (bytes - copied).min(ring - pos);
                let destination = &mut scratch[copied..copied + run];
                if let Some(binding) = self.dma_binding.as_ref() {
                    binding.read(pos, destination);
                } else if let Some(copy) = copy.as_mut() {
                    copy(self.dma_base as usize + pos, destination);
                } else {
                    destination.fill(0);
                    #[cfg(test)]
                    if let Some(image) = self.test_dma_image.get(pos..pos + run) {
                        destination.copy_from_slice(image);
                    }
                }
                copied += run;
            }
            self.core.advance(sound::sb::Step::Mix {
                rate, position_q32: start_q32, step_q32, block, physical: physical_sb,
            }, Some(sound::dma::Completion::Read { bytes: scratch, terminal_count: false }));
        }
        if self.core.playing() {
            self.mix_pos_q32 = self.mix_pos_q32
                .wrapping_add(step_q32.wrapping_mul(block.len() as u64));
        }
    }

    pub(super) fn clock_tick(&mut self, now_ns: u64,
        vpic: &mut IrqLines, irq: u8) {
        let produced = self.mix_pos_q32 >> 32;
        let boundary = self.core.single_boundary();
        let short_probe = self.core.short_probe_active();
        if self.probe_steps == 0
            && self.core.advance(sound::sb::Step::Clock { now: now_ns, produced }, None).irq
            && !vpic.is_requested(irq)
        {
            vpic.raise(irq);
        }
        if let Some(end) = boundary && !self.core.playing() && !short_probe {
            self.refill_until = now_ns.saturating_add(DMA_REFILL_GRACE_NS);
            self.refill_phase = self.mix_pos_q32.saturating_sub(end << 32);
            self.refill_rate = self.core.rate();
        }
        // Re-anchor the count-read estimator on the reconciled cursor and
        // measure the frames-per-nanosecond slope from this pump interval. A cursor
        // behind the previous anchor is a session restart — drop the
        // monotonicity floor with it (the slope survives: the machine's
        // clock ratio didn't change with the transfer).
        let frames = self.core.cursor_frames();
        if self.core.playing() {
            let df = frames.wrapping_sub(self.est_frames);
            let dt = now_ns.wrapping_sub(self.est_ns);
            // Sane interval only: forward, sub-second-ish, cursor moved.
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
    }

    /// The estimated play cursor for a count/address read *between* pumps:
    /// the last reconciled position plus elapsed nanoseconds × measured slope,
    /// capped and monotonic (see the `est_*` field docs). With no slope
    /// measured yet this degrades to the pump-quantized cursor.
    fn dma_pos_estimate(&mut self, now: u64) -> u64 {
        let dt = now.wrapping_sub(self.est_ns);
        let adv = if dt < 1 << 40 {
            ((dt as u128 * self.est_slope as u128) >> 32) as u64
        } else {
            0
        };
        let mut pos = self.est_frames.saturating_add(adv).min(self.est_cap);
        if self.est_served > pos && self.est_served >= self.est_frames {
            pos = self.est_served; // a lagging re-anchor holds, never rewinds
        }
        self.est_served = pos;
        pos
    }

    /// Emulated DMA current-address/count read: serve the active SB channel's
    /// live state from the card's play cursor (auto-init down-count), other
    /// channels from the captured base programming. The flip-flop and the
    /// programmed base are the controller's — ours; the cursor is the card's.
    fn dma_read(
        &mut self,
        now: u64,
        dma: &mut Dma8237,
        b: &Blaster,
        is_cnt: bool,
        chan: usize,
        hi_ctrl: bool,
    ) -> u8 {
        let is_active = chan == b.dma8 as usize || chan == b.dma16 as usize;
        // The guest reading the active channel's count = it serviced the block
        // (it computed where to refill). Extend the card's commit horizon.
        if is_cnt && is_active {
            self.core.mark_block_serviced();
        }
        let ff = if hi_ctrl { &mut dma.ff_hi } else { &mut dma.ff_lo };
        let low = !*ff;
        *ff = !*ff;
        if self.core.playing() && is_active {
            // Latched at the low-byte read so the lo/hi pair is coherent —
            // the estimator must not advance between the two halves (the
            // hi/lo tear is the very thing a driver's tolerance loop probes
            // for). Estimated, not pump-quantized: a poll loop watching for
            // the cursor to enter a window needs it to move smoothly.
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
        if is_active && self.dma_channel == chan && self.dma_count_gen == dma.count_gen[chan]
            && p.mode & 0x10 != 0 && self.core.dma_progress().0 != 0
        {
            let (count, consumed) = self.core.dma_cursor();
            let value = if is_cnt { count } else { p.addr.wrapping_add(consumed) };
            return if low { value as u8 } else { (value >> 8) as u8 };
        }
        // Post-terminal-count state: a finished single-cycle transfer reads
        // count 0xFFFF (underflow) and the address one past the end, until the
        // channel is restarted — not the base programming.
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

/// Serve the armed SB channel's live addr/count from the real 8237;
/// everything else from the captured guest programming.
#[allow(clippy::too_many_arguments)]
fn native_dma_read<A: crate::Core>(
pt: &mut NativeSb,
machine: &mut A,
    dma: &mut Dma8237,
    b: &Blaster,
    port: u16,
    is_cnt: bool,
    chan: usize,
    hi_ctrl: bool,
) -> u8 {
    let host = if chan == b.dma8 as usize { Some(pt.card().dma8) }
               else if chan == b.dma16 as usize { pt.card().dma16 }
               else { None };
    if dma.ch[chan].armed
        && let Some(h) = host {
            // Serve the *live* transfer state for the armed SB channel,
            // lo/hi via the controller byte-pointer flip-flop; snapshot
            // the full u16 at the low-byte read so the pair is coherent.
            let ff = if hi_ctrl { &mut dma.ff_hi }
                     else { &mut dma.ff_lo };
            let low = !*ff;
            *ff = !*ff;
            if low {
                let live_count = crate::kernel::drivers::sb_guest::real_8237_count(machine, h);
                let p = dma.ch[chan].prog;
                dma.read_latch = if is_cnt {
                    // Count register: the real 8257's live current-count —
                    // decrements during playback, 0xFFFF at terminal
                    // (Dune2's 0x4D8 ISR relies on this).
                    live_count
                } else {
                    // Address register: the 8237 advances the address as
                    // it decrements the count. Derive the current address
                    // from the count delta so it stays in the *guest*
                    // buffer space — the real chip holds the remapped
                    // contiguous address. ROTT / the Apogee Sound System
                    // track 16-bit playback progress by reading *this*,
                    // not the count; a frozen address looks like a dead
                    // DMA channel and fails their playback self-test.
                    p.addr.wrapping_add(p.count.wrapping_sub(live_count))
                };
            }
            let v = dma.read_latch;
            return if low { v as u8 } else { (v >> 8) as u8 };
        }
    dma.io_read(machine, port)
}

#[cfg(test)]
mod single_cycle_tests {
    use super::*;

    #[test]
    fn fast_and_normal_dma_reads_share_a_latched_word() {
        let mut card = SoundBlaster::new();
        let mut dma = Dma8237::new();
        if let SbDevice::Emulated(sb) = &mut card.device {
            sb.core.begin(sound::sb::Start { bits: 16, stereo: true, signed: true,
                single: false, block_override: Some(65535) }, 1024, true, 0);
        }
        assert_eq!(card.dma_poll(&mut dma, 0xd8, Some(0), 0), Some(0));
        assert_eq!(card.dma_poll(&mut dma, 0xc6, None, 0), Some(0xff));
        // The worker consumes half the ring between low and high reads.
        let SbDevice::Emulated(sb) = &mut card.device else { unreachable!() };
        sb.mix_pos_q32 = 128 << 32;
        sb.clock_tick(1_000_000, &mut IrqLines::new(), 7);
        assert_eq!(sb.dma_read(1_000_000, &mut dma, &card.blaster, true, 5, true), 1);
        // A new pair now observes the new cursor, even if the normal path
        // consumes its first byte and the shortcut consumes its second.
        dma.io_write(0xd8, 0);
        assert_eq!(sb.dma_read(1_000_000, &mut dma, &card.blaster, true, 5, true), 0xff);
        assert_eq!(card.dma_poll(&mut dma, 0xc6, None, 2_000_000), Some(0));
    }

    #[test]
    fn dma_shortcut_preserves_other_controller_and_rejects_programming() {
        let mut card = SoundBlaster::new();
        let mut dma = Dma8237::new();
        dma.ch[1].prog.count = 0x1234;
        dma.ch[5].prog.count = 0x5678;
        assert_eq!(card.dma_poll(&mut dma, 3, None, 0), Some(0x34));
        assert_eq!(card.dma_poll(&mut dma, 0xc6, None, 0), Some(0x78));
        assert_eq!(card.dma_poll(&mut dma, 0xd8, Some(0xff), 0), Some(0));
        assert_eq!(card.dma_poll(&mut dma, 3, None, 0), Some(0x12));
        assert_eq!(card.dma_poll(&mut dma, 0xc6, None, 0), Some(0x78));
        let before = (dma.ff_lo, dma.ff_hi, dma.read_latch, dma.ch[5].prog.count);
        for (port, write) in [(0xc6, Some(0)), (0xc4, None), (0xca, None), (0xd0, None)] {
            assert_eq!(card.dma_poll(&mut dma, port, write, 0), None);
        }
        assert_eq!((dma.ff_lo, dma.ff_hi, dma.read_latch, dma.ch[5].prog.count), before);
    }

    #[test]
    fn resident_fm_status_tracks_timer_control_and_preserves_dsp_reads() {
        let mut card = SoundBlaster::new();
        assert_eq!(card.fm_status(0x388), Some(0));
        assert_eq!(card.fm_status(0x22a), None);
        let SbDevice::Emulated(sb) = &mut card.device else { unreachable!() };
        sb.core.port_write(0x226, 1, 0);
        sb.core.port_write(0x226, 0, 0); // Leave the DSP's AA response queued.
        sb.core.port_write(0x388, 4, 0);
        sb.core.port_write(0x389, 0x21, 0);
        for port in 0x388..=0x38b { assert_eq!(card.fm_status(port), Some(0xc0)); }
        let SbDevice::Emulated(sb) = &mut card.device else { unreachable!() };
        assert_eq!(sb.core.port_read(0x22a), 0xaa);
        sb.core.port_write(0x388, 4, 0);
        sb.core.port_write(0x389, 0x80, 0);
        assert_eq!(card.fm_status(0x388), Some(0));
    }

    fn start(sb: &mut EmulatedSb) {
        sb.core.begin(sound::sb::Start { bits: 8, stereo: false, signed: false,
            single: true, block_override: Some(879) }, 880, false, 0);
    }

    #[test]
    fn chained_dma_yields_without_padding_and_preserves_fractional_phase() {
        let mut sb = EmulatedSb::new();
        sb.core.port_write(0x22c, 0x40, 0);
        sb.core.port_write(0x22c, 0xe9, 0);
        sb.test_dma_image.resize(880, 255);
        start(&mut sb);
        let mut irq = IrqLines::new();
        let mut played = 0;
        for tick in 1..=21 {
            let now = tick * 1_000_000;
            let n = sb.mix_limit(now, 48_000, 48, false);
            let mut samples = [(0, 0); 48];
            sb.mix_resident(48_000, &mut samples[..n], false, None);
            assert!(samples[..n].iter().all(|&(l, r)| l > 0 && r > 0));
            sb.clock_tick(now, &mut irq, 7);
            played += n;
        }
        assert_eq!(played, 972); // ceil(880 * 48000 / 43478)
        assert!(irq.is_requested(7));
        assert_eq!(sb.mix_limit(21_500_000, 48_000, 48, false), 0);
        let carry = sb.refill_phase;
        assert!(carry > 0);
        sb.core.port_read(0x22e);
        start(&mut sb);
        assert_eq!(sb.mix_limit(21_600_000, 48_000, 36, false), 36);
        assert_eq!(sb.mix_pos_q32, carry);
    }

    #[test]
    fn queued_output_absorbs_a_late_chained_refill_without_padding() {
        let mut sb = EmulatedSb::new();
        start(&mut sb);
        sb.take_restart();
        sb.mix_pos_q32 = (880 << 32) + 1234;
        sb.clock_tick(100_000_000, &mut IrqLines::new(), 7);
        // The guest can be delayed beyond two milliseconds by a disk read.
        // While the sink still has a reserve, no silence should be committed.
        assert_eq!(sb.mix_limit(115_000_000, 48_000, 48, true), 0);
        start(&mut sb);
        assert_eq!(sb.mix_limit(116_000_000, 48_000, 48, true), 48);
        assert_eq!(sb.mix_pos_q32, 1234);
    }

    #[test]
    fn an_unchained_effect_releases_other_audio_after_the_handoff_deadline() {
        let mut sb = EmulatedSb::new();
        start(&mut sb);
        sb.take_restart();
        sb.mix_pos_q32 = 880 << 32;
        sb.clock_tick(100_000_000, &mut IrqLines::new(), 7);
        assert_eq!(sb.mix_limit(101_000_000, 48_000, 48, false), 0);
        assert_eq!(sb.mix_limit(102_000_000, 48_000, 48, false), 48);
        assert!(!sb.core.playing());
    }
}
