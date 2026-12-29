//! The machine, probed once, as types.
//!
//! Everything the kernel needs to know about the hardware/host it landed on
//! is detected EAGERLY here, at one fixed point early in startup, and frozen
//! into [`Platform`] — an immutable, write-once description. Policy code
//! (VGA passthrough vs emulation, native vs substitute BIOS, console
//! routing, per-personality I/O bitmaps) derives from these types with
//! exhaustive matches; nothing downstream probes hardware lazily or keeps a
//! private `static` verdict. Adding an enum variant breaks every policy
//! site at compile time — deliberately.

use crate::Core;
use arch_abi::mapping::{Access, Attributes, PageMapping, PhysicalFrame};
use arch_abi::page_supply::{FrameLayout, FrameOwnership};

/// A mode advertised by the machine's physical video BIOS. Its physical base,
/// bank window and firmware mode number are kernel platform facts, not state
/// of the VGA emulator.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct VbeMode {
    pub number: u16,
    /// The physical mode permits standard VGA register/DAC access. RetroOS
    /// deliberately does not expose this promise to applications; it uses it
    /// only to choose how its substitute VBE services drive the real card.
    pub vga_compatible: bool,
    pub physical_base: u32,
    pub width: u16,
    pub height: u16,
    /// Preferred/native linear pitch, retained for physical display setup.
    pub pitch: u16,
    pub banked_pitch: u16,
    pub linear_pitch: u16,
    pub bits_per_pixel: u8,
    pub format: crate::kernel::display::FormatSpec,
    /// VBE ModeInfoBlock.DirectColorModeInfo D0: the direct-colour lookup
    /// ramp may be programmed through VBE 4F09h.
    pub programmable_ramp: bool,
    pub window_segment: u16,
    pub window_granularity_kb: u16,
    pub window_size_kb: u16,
    /// Additional complete images advertised by the BIOS (zero means one
    /// visible image total). The guest may use every advertised image for
    /// page flipping, so ownership capture covers all of them.
    pub banked_image_pages: u8,
    pub linear_image_pages: u8,
    /// Exact byte span occupied by all advertised images at this mode's pitch.
    pub framebuffer_bytes: u32,
}

impl VbeMode {
    /// A VBE 4F02h request for this mode as the emulated VGA's registers see it.
    pub(crate) fn display(self, request: u16) -> vga::Display {
        vga::Display::SvgaVbe { mode: vga::VbeMode {
            number: self.number,
            width: self.width,
            height: self.height,
            bpp: self.bits_per_pixel,
            linear: request & 0x4000 != 0,
            framebuffer_bytes: self.framebuffer_bytes,
        } }
    }

    /// The firmware's pitch for the access path a 4F02h request selected.
    pub(crate) fn pitch(self, request: u16) -> u16 {
        if request & 0x4000 != 0 { self.linear_pitch } else { self.banked_pitch }
    }

    /// Indexed modes and programmable ramps accept VBE palette calls.
    pub(crate) fn palette_capable(self) -> bool {
        matches!(self.format, crate::kernel::display::FormatSpec::Indexed8) || self.programmable_ramp
    }
}

/// A BIOS mode already validated for use as the kernel display.
///
/// The raw mode list remains [`VbeMode`] because DOS must see everything the
/// firmware advertises. Only the BIOS driver can mint this narrower type, so
/// `Display` never has to reject a selected mode or recover its VGA token.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct VbeDisplayMode {
    mode: VbeMode,
    pub(crate) rgb: crate::kernel::display::PixelFormat,
    scanout: VbeDisplayScanout,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum VbeDisplayScanout {
    Linear { offset: usize, pages: usize },
    Banked,
}

impl VbeDisplayMode {
    pub(crate) fn try_from_bios_mode(mode: VbeMode) -> Option<Self> {
        let crate::kernel::display::FormatSpec::Packed(rgb) = mode.format else {
            return None;
        };
        if mode.physical_base != 0 {
            let offset = mode.physical_base as usize & (crate::PAGE_SIZE - 1);
            let bytes = usize::from(mode.pitch).checked_mul(usize::from(mode.height))?;
            let pages = offset.checked_add(bytes)?.div_ceil(crate::PAGE_SIZE);
            let end = arch_abi::FB_WINDOW_BASE
                .checked_add(pages.checked_mul(crate::PAGE_SIZE)?)?;
            (end <= arch_abi::FB_WINDOW_END).then_some(Self {
                mode,
                rgb,
                scanout: VbeDisplayScanout::Linear { offset, pages },
            })
        } else if mode.window_segment != 0
            && mode.window_granularity_kb != 0
            && mode.window_size_kb != 0
        {
            Some(Self { mode, rgb, scanout: VbeDisplayScanout::Banked })
        } else {
            None
        }
    }

    pub fn mode(self) -> VbeMode { self.mode }

    pub(crate) fn into_parts(
        self,
    ) -> (VbeMode, crate::kernel::display::PixelFormat, VbeDisplayScanout) {
        (self.mode, self.rgb, self.scanout)
    }
}

#[derive(Clone, Copy)]
pub struct Platform {
    pub host: Host,
    /// Guest VGA port programming reaches a real adapter rather than an
    /// emulated `VgaState`. Runtime ownership lives in `NativeVga`/`Display`.
    pub vga_passthrough: bool,
    /// What sound hardware answered (probe fact).
    ///
    /// A *fact*, not a capability: that a Sound Blaster answered is frozen
    /// here, but the card itself is a move-only value with one owner
    /// (`sb16::Sb16`), and `Platform` is a snapshot. It used to be
    /// mirrored here as `sb_card` + `sb_wiring`, which is how every DOS
    /// thread came to mint its own copy of the machine's one card.
    pub audio_hw: AudioHw,
    pub firmware: Firmware,
    /// Fixed framebuffer dimensions (GOP). Hosted sinks have no size limit;
    /// native BIOS adapters supply their own mode catalogue instead.
    pub framebuffer_size: Option<(usize, usize)>,
    /// Preferred packed mode advertised by the native video BIOS. It may be a
    /// linear framebuffer or a firmware-banked aperture.
    /// Discovered once at boot; selecting/mapping it still requires ownership
    /// of the move-only `VgaCap`.
    pub vbe_mode: Option<VbeDisplayMode>,
    /// Packed mode reserved for software Voodoo scanout. Exact 640x480 comes
    /// first; programmable 16-bit modes can put the SST-1 CLUT in the physical
    /// RAMDAC, while fixed-ramp modes require CPU-side colour conversion.
    pub voodoo_vbe_mode: Option<VbeDisplayMode>,
    /// Whether a DOS personality gets an SST-1 on its PCI bus. Native VGA
    /// requires a selected VBE sink; GOP/host surfaces work directly; a
    /// headless machine exposes no card whose output it cannot present.
    pub voodoo_emulation: bool,
    pub audio: Audio,
    /// The real card exposes Cirrus-style save/restore readbacks (CR22
    /// latches, CR24 AC flip-flop, CR26 AC index). With them, task
    /// save/restore is exact without trapping 0x3C0/0x3DA; without them the
    /// snapshot is best-effort (warned at boot). Always false off VgaCard.
    pub vga_readback: bool,
    /// A host filesystem transport answered — the native backend punch-through
    /// (hosted) or the COM1 client (metal / the Python bridge). Whether it ends
    /// up as `/host`, as the root, or unused is `startup`'s mount policy.
    pub debug: DebugSink,
}


/// What is running the kernel.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Host {
    /// QEMU (the loader saw fw_cfg). Not a VGA reference: its VGA device
    /// model gets planes, text odd/even, the PEL mask and the retrace bit
    /// wrong, and the kernel no longer carries compensations for any of it —
    /// run QEMU with `--firmware uefi`, where the guest never touches a
    /// legacy card. Kept as a fact because a few genuinely QEMU-shaped
    /// decisions remain (the deliberately misaligned sb16 strap).
    Qemu,
    /// Real hardware — or an emulator without fw_cfg (Bochs), which earns
    /// real-hardware treatment: trust the devices.
    Metal,
    /// The hosted interpreter backend (arch-interp as a host process).
    Interp,
}

/// Move-only proof of exclusive access to the physical VGA adapter.
#[derive(Debug)]
pub struct VgaCap {
    _private: (),
}

/// Exclusive physical-display ownership. This is deliberately state-free:
/// the BIOS display service owns the active Legacy/VBE state, while this
/// value only proves that the DOS thread owns the physical display.
#[derive(Debug)]
pub struct NativeVga(VgaCap);

impl Default for NativeVga {
    fn default() -> Self { Self::new() }
}

impl NativeVga {
    pub fn new() -> Self {
        Self(VgaCap { _private: () })
    }

    pub(crate) fn into_cap(self) -> VgaCap { self.0 }
    pub(crate) fn cap(&self) -> &VgaCap { &self.0 }
    pub(crate) fn cap_mut(&mut self) -> &mut VgaCap { &mut self.0 }
    /// Mark the hardware state authoritative again after a complete software
    /// VGA has been restored into the adapter.
    pub(crate) fn restored(cap: VgaCap) -> NativeVga { NativeVga(cap) }
}

pub struct ProbedPlatform {
    pub facts: Platform,
    pub display: crate::kernel::display::Display,
    pub audio: AudioToken,
}

/// The initialized kernel-owned audio capability discovered at boot. Like the
/// display token, this is deliberately kept out of the frozen fact table: it
/// is unique mutable authority, carried once into its runtime owner.
pub enum AudioToken {
    Hda(&'static mut crate::kernel::drivers::hda::Hda),
    Ac97(&'static mut crate::kernel::drivers::ac97::Ac97),
    Host(crate::kernel::sound::HostDevice),
    None,
}


/// Real-mode firmware at the legacy ROM window.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Firmware {
    /// A legacy BIOS owns F000 (far-JMP at the reset vector): DOS threads
    /// use the real ROM services.
    NativeBios,
    /// No ROM (UEFI metal, interp's zeroed RAM): the DOS personality
    /// installs its substitute Rust BIOS (`dos/bios.rs`).
    Substitute,
}

/// What sound hardware answered — pure probe fact, no policy. Which of
/// these the guest may drive itself, and what the kernel does with the rest,
/// is [`Audio`], decided later from the boot config.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AudioHw {
    /// A real Sound Blaster answered a DSP reset with 0xAA.
    Sb,
    /// An Intel HD Audio controller on PCI (class 04:03).
    Hda,
    /// An AC'97 codec on PCI.
    Ac97,
    /// The executable supplied a host PCM output.
    Host,
    /// A backend installed a sink behind the canonical port window (hosted).
    PortWindow,
    /// Nothing answered.
    None,
}

impl AudioHw {
    /// The default verdict for this hardware, before config policy: a real
    /// SB is the guest's (only card a DOS program can drive; the cheapest
    /// thing a slow machine can do), everything else is the kernel's to
    /// emulate through.
    fn default_verdict(self) -> Audio {
        match self {
            AudioHw::Sb => Audio::NativeSb,
            AudioHw::Hda => Audio::EmulatedHda,
            AudioHw::Ac97 => Audio::EmulatedAc97,
            AudioHw::Host => Audio::EmulatedHost,
            AudioHw::PortWindow => Audio::EmulatedPortWindow,
            AudioHw::None => Audio::EmulatedSilent,
        }
    }
}

/// The audio path — who owns the sound hardware and what renders through
/// it. Derived from [`AudioHw`] plus the boot config's `SB_AUDIO=` policy
/// (`apply_audio_mode`), never probed directly.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Audio {
    /// The guest owns a real Sound Blaster. DSP traffic reaches the card,
    /// guest 8237 programming is remapped, and its IRQ reaches the guest
    /// vPIC. An independently detected HDA controller may still provide a
    /// kernel sink for other sources and for a later switch to mixing.
    NativeSb,
    /// A real Sound Blaster on a BIOS machine that the owner chose to run
    /// EMULATED (`audio=mixed`): the software SB/GUS/GM are emulated as usual
    /// and their canonical PCM renders out the real card as the kernel `sound`
    /// sink (`drivers::sb16`, 16-bit auto-init DMA on channel 5, IRQ 5). Buys
    /// GUS/GM music on a machine that only has an SB — DOOM with wavetable
    /// MIDI on a fast Pentium — at the cost of mixing every source in
    /// software. Not a probe verdict: one card has one owner, so this is a
    /// judgment about CPU budget that only the machine's owner can make.
    SbSink,
    /// The software SB16 renders into Intel HD Audio. A real SB may be parked
    /// for a later switch to native DOS ownership or SB-backed mixing.
    EmulatedHda,
    /// No card; the software SB16 renders through the kernel sound API into
    /// the AC'97 codec found on PCI (UEFI-class metal).
    EmulatedAc97,
    /// No card or codec; rendering goes to the canonical audio port window
    /// (the interpreter's WAV sink answered the signature probe).
    EmulatedPortWindow,
    /// Emulated devices mixed into the host PCM output.
    EmulatedHost,
    /// Nothing answers. Emulation still satisfies device detection (games
    /// configure and run); playback is dropped.
    EmulatedSilent,
}

impl Audio {
    fn name(self) -> &'static str {
        match self {
            Self::NativeSb => "NativeSb",
            Self::SbSink => "SbSink",
            Self::EmulatedHda => "EmulatedHda",
            Self::EmulatedAc97 => "EmulatedAc97",
            Self::EmulatedHost => "EmulatedHost",
            Self::EmulatedPortWindow => "EmulatedPortWindow",
            Self::EmulatedSilent => "EmulatedSilent",
        }
    }
    /// Guest SB programming reaches the real card directly (native playback),
    /// vs the software DSP. Phase A always emulates — even with a real SB16
    /// present it is a kernel sink, not guest-owned — so this is always false.
    /// Phase B makes it dynamic (true while a DOS program drives the card).
    /// The guest owns the Sound Blaster: its DSP/mixer ports are granted
    /// through the IOPB and its DMA is remapped onto the real 8237.
    pub fn sb_passthrough(self) -> bool {
        matches!(self, Audio::NativeSb)
    }
}

/// Where dbg_println bytes go. Installed by the backend long before startup
/// (boot prints need it); recorded here so policy can reason about it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DebugSink {
    /// Port 0xE9 debugcon (QEMU/Bochs `-debugcon`; harmlessly absent on
    /// real metal).
    Debugcon,
    /// The host process's stdout (hosted backend).
    HostStdout,
}

/// Environment facts only the ENTRY crate knows — injected before `probe`
/// instead of selected by `cfg`. Metal installs `{ metal, Debugcon,
/// fbcon::active }`; the hosted entry installs `{ interp, HostStdout,
/// || false }`. The default (never installed) describes a bare headless
/// substitute machine, so a `probe` without an entry is coherent, not UB.
#[derive(Clone, Copy)]
pub struct HostEnv {
    /// The framebuffer this backend presents into, if any: a GOP framebuffer
    /// on metal, a window-sized buffer on hosted. Probed once — the kernel
    /// writes into it directly rather than through a present callback.
    pub framebuffer: fn() -> Option<crate::kernel::display::Display>,
    /// Where boot debug bytes were routed (recorded for policy).
    pub debug: DebugSink,
    /// True on the bare-metal backend (chooses Metal/Qemu vs Interp for host).
    pub is_metal: bool,
}

impl HostEnv {
    fn host(&self, is_qemu: bool) -> Host {
        if !self.is_metal {
            Host::Interp
        } else if is_qemu {
            Host::Qemu
        } else {
            Host::Metal
        }
    }
}

static HOST_ENV: spin::Mutex<HostEnv> = spin::Mutex::new(HostEnv {
    framebuffer: || None,
    debug: DebugSink::HostStdout,
    is_metal: false,
});

/// Install the entry's environment facts. Boot-time single-threaded; call
/// before `probe`.
pub fn set_host_env(env: HostEnv) {
    *HOST_ENV.lock() = env;
}

fn host_env() -> HostEnv {
    *HOST_ENV.lock()
}

static PLATFORM: spin::Mutex<Option<Platform>> = spin::Mutex::new(None);

fn update_platform<R>(update: impl FnOnce(&mut Platform) -> R) -> R {
    update(PLATFORM.lock().as_mut().expect("platform not probed"))
}

/// Record the machine's capabilities before startup configures its devices.
pub fn probe<A: crate::Core>(
    machine: &mut A,
    boot: &crate::BootConfig,
) -> ProbedPlatform {
    let (audio_hw, audio_token) = probe_audio(machine);
    // Metal: ask the hardware. Hosted: the answers are properties of the
    // backend itself — the interp port bus has no VGA device and its zeroed
    // guest RAM never contains a ROM — and its guest address space doesn't
    // even exist yet this early, so there is nothing to probe.
    let env = host_env();
    let p = {
        // Display resolution, unified across backends by precedence:
        //   fbcon → present-sink → metal ⇒ VGA card, else headless.
        //
        // A GOP linear framebuffer (fbcon active) wins: even when a legacy VGA
        // card also answers its I/O ports, the framebuffer — not the dead
        // legacy register file — drives the panel (a UEFI laptop mislabelled
        // `VgaCard` painted blank). `fbcon::init` panics rather than declining
        // a linear framebuffer it cannot render into, so reaching this point
        // with no framebuffer means none was OFFERED, not that one was
        // rejected: the loader left us in VGA text mode.
        //
        // Which then makes the last step a fact about the backend, not a probe.
        // Metal with no framebuffer and no present sink is a legacy PC that
        // booted in text mode — it HAS a VGA card, by construction. The old
        // `vga_card_answers()` (write the SEQ index, read it back) only ever
        // confirmed what `is_metal` already implied: the hosted port bus has no
        // VGA device to answer, and a metal machine that boots this way does.
        let (vga_passthrough, display) = if let Some(fb) = (env.framebuffer)() {
            (false, Some(fb))
        } else if crate::kernel::display::host_present_sink_installed() {
            (false, Some(crate::kernel::display::Display::host()))
        } else if env.is_metal {
            // Constructing the VGA display saves and mode-sets the card. The
            // driver needs the platform's direct-port/readback facts, so defer
            // that operation until those facts have been published below.
            (true, None)
        } else {
            (false, Some(crate::kernel::display::Display::headless()))
        };

        // Who owns the IVT follows from WHO DRIVES THE DISPLAY — not from a
        // probe of the ROM. A real VGA card scanning out its own memory IS the
        // legacy PC: such a machine has a ROM, and its video services are
        // authoritative precisely because the card the ROM programs is the
        // panel. That is also why we need it — the ROM drives the modes.
        //
        // Every other display path needs the substitute BIOS, and `install`
        // is all-or-nothing (all 256 IVT slots), so this is one verdict:
        //   * Framebuffer / HostWindow — the panel is OURS to paint from the
        //     emulated `VgaState`. A ROM INT 10h here would faithfully mode-set
        //     a card that is not the display and write VRAM nothing renders
        //     from: the guest sees a frozen screen. The ROM must not own 10h,
        //     hence not the IVT.
        //   * Headless — the hosted backend, whose zeroed guest RAM has no ROM
        //     to call in the first place.
        //
        // This replaced sniffing for the far-JMP (0xEA) at the reset vector
        // F000:FFF0. That inferred "a ROM exists", which is neither what the
        // consumer needs nor reliable: it is one opcode byte against arbitrary
        // firmware code (OVMF has `0F 20 C0 A8 01` there), and it answered
        // wrongly for a legacy-booted machine handed a framebuffer — real ROM
        // present, but its video services still not authoritative.
        let firmware = if vga_passthrough {
            Firmware::NativeBios
        } else {
            Firmware::Substitute
        };

        let vga_readback = vga_passthrough && vga_readback_answers();

        let framebuffer_size = display.as_ref().map(|display| display.composition_size(0, 0))
            .filter(|&(width, height)| width != 0 && height != 0);
        (Platform {
            host: env.host(boot.is_qemu),
            vga_passthrough,
            firmware,
            framebuffer_size,
            vbe_mode: None,
            voodoo_vbe_mode: None,
            voodoo_emulation: false,
            vga_readback,
            audio_hw,
            // Policy comes later, when RETROOS.INI is readable
            // (`apply_audio_mode`); until then, the hardware's default.
            audio: audio_hw.default_verdict(),
            debug: env.debug,
        }, display)
    };

    let (p, display) = p;
    *PLATFORM.lock() = Some(p);
    let display = display.unwrap_or_else(|| {
        crate::kernel::display::Display::new_vga(NativeVga::new().into_cap())
    });
    let host = match p.host { Host::Qemu => "Qemu", Host::Metal => "Metal", Host::Interp => "Interp" };
    let firmware = match p.firmware { Firmware::NativeBios => "NativeBios", Firmware::Substitute => "Substitute" };
    let debug = match p.debug { DebugSink::Debugcon => "Debugcon", DebugSink::HostStdout => "HostStdout" };
    crate::compact_println!(
        "Platform: host={} vga_passthrough={} firmware={} audio={} debug={}",
        host, p.vga_passthrough, firmware, p.audio.name(), debug,
    );
    ProbedPlatform { facts: p, display, audio: audio_token }
}

/// The frozen platform description. Panics if `probe` has not run — an init
/// ordering bug that should be loud.
/// Apply the boot config's sound-mode policy to the frozen probe. Called
/// exactly once by `startup`, after the mounts make RETROOS.INI readable and
/// before anything reads `audio` (io_policy's IOPB build, the bank burn, the
/// first guest).
///
/// The probe reports which card answered; this decides who owns it. Only a
/// real Sound Blaster is guest-drivable, so only there is there a choice —
/// HDA/AC'97 are PCI codecs no DOS program can address and are always
/// emulated. `mixed` costs a software mix of every source plus the ~5 MB GM
/// bank, and buys GUS/GM wavetable music on an SB-only machine; `native`
/// hands the card over and avoids loading the GM bank until an owner switches
/// to kernel mixing.
/// This is also where the machine's Sound Blaster is MINTED, because it is the
/// first moment its wiring can be known: an SB16 reports its own straps, but a
/// pre-SB16 card's are physical jumpers that only `SB_AUDIO=native <irq> <dma>`
/// can describe. The capability is returned to the caller to give to an owner;
/// `None` means no card anyone can drive, whatever the mode says.
pub fn apply_audio_mode<A: crate::Core>(
    machine: &mut A,
    mixed: bool,
    declared: Option<crate::kernel::drivers::sb16::SbWiring>,
    pnp: Option<crate::kernel::drivers::isapnp::SbResources>,
) -> Option<crate::kernel::drivers::sb16::Sb16> {
    // PnP owns discovery and configuration first. Only genuine absence
    // permits a legacy base sweep; failure on a PnP card is not absence.
    use crate::kernel::drivers::{isapnp, sb16};
    let card = match isapnp::probe_sb(machine, pnp) {
        isapnp::SbProbe::Configured(base, wiring) => sb16::from_pnp(machine, base, wiring),
        isapnp::SbProbe::Absent => sb16::scan(machine, declared),
        isapnp::SbProbe::Failed => None,
    };
    let kernel_audio = get().audio_hw;
    let detected = if card.is_some() { AudioHw::Sb } else { kernel_audio };
    // When HDA is present it is the kernel mixer's output, leaving the real
    // SB available for native DOS ownership. Without HDA, mixed mode uses the
    // SB itself and therefore requires its 16-bit DMA channel.
    let audio = match (&card, mixed) {
        (Some(_), true) if kernel_audio == AudioHw::Hda => Audio::EmulatedHda,
        (Some(c), true) if c.dma16 == Some(5) => Audio::SbSink,
        (Some(_), true) => {
            crate::compact_println!(
                "Audio: SB_AUDIO=mixed needs SB DMA channel 5 and this card lacks it — \
                 running the card natively instead"
            );
            Audio::NativeSb
        }
        (Some(_), false) => Audio::NativeSb,
        // No card: whatever else the machine has (or silence).
        (None, _) => match detected {
            AudioHw::Sb => Audio::EmulatedSilent,
            hw => hw.default_verdict(),
        },
    };
    update_platform(|platform| {
        platform.audio_hw = detected;
        platform.audio = audio;
    });
    crate::compact_println!("Audio: {} ({})", audio.name(),
        if mixed { "SB_AUDIO=mixed" } else { "SB_AUDIO=native" });
    card
}

/// Complete boot-time display discovery after the pristine BIOS environment
/// exists. This records a descriptor only; it neither sets the mode nor maps
/// the framebuffer.
pub fn set_vbe_mode(mode: Option<VbeDisplayMode>) {
    let passthrough = update_platform(|platform| {
        platform.vbe_mode = mode;
        platform.vga_passthrough
    });
    match mode {
        Some(selected) => {
            let m = selected.mode();
            crate::compact_println!(
            "VBE: selected mode {:#x} {}x{} pitch={} phys={:#x} bank={:04x}:{}K/{}K",
            m.number, m.width, m.height, m.pitch, m.physical_base,
            m.window_segment, m.window_granularity_kb, m.window_size_kb,
            )
        },
        None if passthrough => {
            crate::compact_println!("VBE: no usable packed mode; selected display is Mode 13h")
        }
        None => {}
    }
}

/// Select and freeze the packed BIOS surface used when the software Voodoo
/// takes display ownership. Discovery has already parsed the ROM catalogue;
/// this is policy over those immutable facts, not another firmware probe.
pub fn set_voodoo_vbe_mode(modes: Option<&[VbeMode]>, surface_available: bool) {
    let selected = modes.and_then(|modes| {
        modes.iter().copied()
            .filter_map(VbeDisplayMode::try_from_bios_mode)
            .filter(|mode| mode.mode.width >= 640 && mode.mode.height >= 480)
            .filter_map(|mode| {
                use crate::kernel::display::PixelFormat;
                let format_rank = match (mode.rgb, mode.mode.programmable_ramp) {
                    (PixelFormat::RGB565, true) => 0,
                    (PixelFormat::RGB555, true) => 1,
                    (PixelFormat::RGB888, _) => 2,
                    (PixelFormat::NATIVE, _) => 3,
                    (PixelFormat::RGB565, false) => 4,
                    (PixelFormat::RGB555, false) => 5,
                    _ => return None,
                };
                let exact = mode.mode.width == 640 && mode.mode.height == 480;
                Some((mode, (!exact, format_rank,
                    u32::from(mode.mode.width) * u32::from(mode.mode.height),
                    mode.scanout == VbeDisplayScanout::Banked)))
            })
            .min_by_key(|&(_, key)| key)
            .map(|(mode, _)| mode)
    });
    let passthrough = update_platform(|platform| {
        platform.voodoo_vbe_mode = selected;
        platform.voodoo_emulation = if platform.vga_passthrough { selected.is_some() } else { surface_available };
        platform.vga_passthrough
    });
    match selected {
        Some(selected) => {
            let m = selected.mode();
            crate::compact_println!(
                "VBE: Voodoo mode {:#x} {}x{}x{} format={}:{}@{},{}@{},{}@{} ramp={}",
                m.number, m.width, m.height, m.bits_per_pixel,
                selected.rgb.bytes_per_pixel,
                selected.rgb.red_size, selected.rgb.red_pos,
                selected.rgb.green_size, selected.rgb.green_pos,
                selected.rgb.blue_size, selected.rgb.blue_pos,
                if m.programmable_ramp { "programmable" } else { "fixed" },
            );
        }
        None if passthrough =>
            crate::compact_println!("VBE: no supported display mode; Voodoo disabled"),
        None => {}
    }
}

/// Whether boot discovery found a physical SB. No guest may own one before
/// discovery. HDA/AC'97-only systems need no shared mixer state to answer this.
pub(crate) fn sound_blaster_present() -> bool {
    PLATFORM.lock().is_some_and(|platform| platform.audio_hw == AudioHw::Sb)
}

pub fn get() -> Platform {
    PLATFORM.lock().expect("platform::get before probe")
}

/// Probe audio once. PCI drivers return their initialized capability together
/// with the fact recorded in `Platform`; SB presence is separate because its
/// wiring and ownership policy cannot be settled until RETROOS.INI is mounted.
fn probe_audio<A: crate::Core>(machine: &mut A) -> (AudioHw, AudioToken) {
    if let Some(device) = crate::kernel::sound::take_host_output() {
        return (AudioHw::Host, AudioToken::Host(device));
    }
    // Defer all Sound Blaster probing until RETROOS.INI is available, so
    // ISA PnP discovery precedes the legacy DSP sweep in apply_audio_mode.
    if let Some(device) = crate::kernel::drivers::hda::probe(machine) {
        return (AudioHw::Hda, AudioToken::Hda(device));
    }
    if let Some(device) = crate::kernel::drivers::ac97::probe(machine) {
        return (AudioHw::Ac97, AudioToken::Ac97(device));
    }
    if crate::kernel::sound::window_present(machine) {
        return (AudioHw::PortWindow, AudioToken::None);
    }
    (AudioHw::None, AudioToken::None)
}






/// Cirrus-style save/restore readbacks: CR22 (data latches), CR24 (AC
/// flip-flop), CR26 (AC index). Probed FUNCTIONALLY — toggle the AC
/// flip-flop and watch CR24 bit 7 follow — because the capability, not a
/// vendor ID, is what save/restore consumes. Runs at boot while the kernel
/// owns the card, and leaves the AC in a defined state (index phase,
/// address register restored).
fn vga_readback_answers() -> bool {
    use crate::kernel::portio::{inb, outb};
    let crtc_index = inb(0x3D4);
    let _ = inb(0x3DA); // flip-flop → index phase
    outb(0x3D4, 0x24);
    let at_index = inb(0x3D5) & 0x80;
    let ac_addr = inb(0x3C0); // address register readback (incl. PAS)
    outb(0x3C0, ac_addr); // re-latch it: flip-flop → data phase
    let at_data = inb(0x3D5) & 0x80;
    let _ = inb(0x3DA); // back to index phase
    outb(0x3C0, ac_addr); // leave the index latched...
    let _ = inb(0x3DA); // ...and the flip-flop at index phase
    outb(0x3D4, crtc_index);
    at_index == 0 && at_data != 0
}

static USER_TSC_CLOCK: spin::Once<Option<(u64, u64)>> = spin::Once::new();
/// Install immutable clock facts before starting secondary CPUs or user code.
pub fn init_user_tsc_clock(clock: Option<(u64, u64)>) {
    USER_TSC_CLOCK.call_once(|| clock);
}
pub fn user_tsc_clock() -> Option<(u64, u64)> {
    USER_TSC_CLOCK.get().copied().flatten()
}

/// Allocate permanent PCI DMA storage during device setup. Native boot has
/// already supplied the physical RAM map. Hosted has no PCI bus-master devices.
/// This allocation does not depend on the active user address space.
pub(crate) fn dma_pages(pages: usize) -> Option<u64> {
    super::phys_mm::alloc_contig(pages)
}

/// Prepare a mapped DMA buffer before constructing the runtime device.
/// The driver retains the result for the boot lifetime. Only failed setup and
/// unused alignment padding are released, before hardware sees the buffer.
pub(crate) fn dma_buffer(
    pages: usize, alignment_pages: usize, address_bits: u32,
) -> Option<super::drivers::dma::Region> {
    use super::{drivers::dma::{self, Region}, phys_mm};
    if pages == 0 || !alignment_pages.is_power_of_two() { return None; }
    let bytes = pages.checked_mul(crate::PAGE_SIZE)?;
    let raw_pages = pages.checked_add(alignment_pages - 1)?;
    let raw = dma_pages(raw_pages)?;
    let span = (|| {
        let (page, prefix, suffix) = dma::aligned_span(raw, pages, alignment_pages)?;
        let phys = page.checked_mul(crate::PAGE_SIZE as u64)?;
        let end = phys.checked_add(bytes as u64)?;
        if address_bits < 64 && end > (1u64 << address_bits) { return None; }
        let va = dma::reserve(pages)?;
        Some((page, prefix, suffix, phys, va))
    })();
    let Some((page, prefix, suffix, phys, va)) = span else {
        unsafe { phys_mm::free_phys_contig(raw, raw_pages); }
        return None;
    };
    if prefix != 0 { unsafe { phys_mm::free_phys_contig(raw, prefix); } }
    if suffix != 0 { unsafe { phys_mm::free_phys_contig(page + pages as u64, suffix); } }
    map_kernel_physical(va >> 12, pages, page, arch_abi::KernelMapMode::Cacheable);
    unsafe { core::ptr::write_bytes(va as *mut u8, 0, bytes) };
    Some(unsafe { Region::from_mapped(va, phys, bytes) })
}

/// Reserve the final physical channels once wiring is settled. The card carries
/// these buffers through mixer/DOS ownership changes; runtime only looks up data.
pub(crate) fn prepare_sb_dma(card: &mut super::drivers::sb16::Sb16) {
    let low = super::phys_mm::dma_channel_buf(usize::from(card.dma8));
    let high = card.dma16.map_or(0, |channel| super::phys_mm::dma_channel_buf(usize::from(channel)));
    card.set_dma_buffers(low, high);
    crate::compact_println!("Audio: ISA DMA pages DMA{}={:#x} HDMA={:#x}", card.dma8, low, high);
}

/// Privileged device windows belong to platform code, never a user address space.
/// Hosted platforms have no physical device windows.
pub(crate) fn map_kernel_physical(vpage: usize, pages: usize, physical: u64, mode: arch_abi::KernelMapMode) {
    assert!(vpage >= 0xc000_0000 / crate::PAGE_SIZE);
    assert!(vpage.checked_add(pages).is_some_and(|end| end <= 1 << 20));
    #[cfg(target_arch = "x86")]
    crate::arch::map_kernel_physical(vpage, pages, physical, mode);
    #[cfg(not(target_arch = "x86"))]
    {
        let _ = (physical, mode);
        panic!("physical device windows are unavailable on this platform");
    }
}

pub(crate) fn unmap_kernel_pages(vpage: usize, pages: usize) {
    map_kernel_physical(vpage, pages, 0, arch_abi::KernelMapMode::Unmap);
}

/// Unmask a physical ISA IRQ line previously left masked on interrupt entry.
pub(crate) fn isa_unmask_irq(line: u8) {
    #[cfg(target_arch = "x86")]
    crate::arch::isa_unmask_irq(line);
    #[cfg(not(target_arch = "x86"))]
    let _ = line;
}

/// Route and unmask a physical ISA edge-triggered IRQ line (bare metal only).
pub(crate) fn isa_enable_irq(line: u8) {
    #[cfg(target_arch = "x86")]
    crate::arch::isa_enable_irq(line);
    #[cfg(not(target_arch = "x86"))]
    let _ = line;
}

const TEXT_PAGES: usize = 8;
static TEXT_FRAME: spin::Once<u64> = spin::Once::new();

#[cfg(target_arch = "x86")]
pub(crate) fn allocate_text_frame() {
    TEXT_FRAME.call_once(|| super::phys_mm::alloc_contig(TEXT_PAGES).expect("no VGA backing pages"));
}

pub(crate) fn text_frame() -> Option<u64> { TEXT_FRAME.get().copied() }

pub(crate) fn physical_view_allowed(first: u64, count: usize) -> bool {
    let Some(end) = first.checked_add(count as u64) else { return false; };
    let layout = FRAME_LAYOUT.get().expect("physical memory not initialized");
    if !layout.regions().iter().any(|region| first < region.end && region.first < end) {
        return true;
    }
    // These allocations are permanently reserved and intentionally guest-visible.
    text_frame().is_some_and(|text| first >= text && end <= text + TEXT_PAGES as u64)
        || super::phys_mm::contains_dma_channel_pages(first, end)
}

/// A platform-owned firmware/device view with boot-lifetime backing.
pub(super) struct PhysicalView {
    first: u64,
    count: usize,
}

impl PhysicalView {
    pub(super) fn new(first: u64, count: usize) -> Option<Self> {
        if !physical_view_allowed(first, count) { return None; }
        if count != 0 {
            PhysicalFrame::new(first.checked_add((count - 1) as u64)?).ok()?;
        }
        Some(Self { first, count })
    }

    pub(super) fn mapping(&self, offset: usize, attributes: Attributes) -> PageMapping<'static> {
        assert!(offset < self.count);
        let frame = PhysicalFrame::new(self.first + offset as u64).unwrap();
        // This range excludes allocator RAM apart from permanent device buffers.
        PageMapping::borrowed(frame, Access::ReadWrite, attributes)
    }
}

struct SharedPagesInner {
    base: core::ptr::NonNull<u8>,
    pages: usize,
}

unsafe impl Send for SharedPagesInner {}
unsafe impl Sync for SharedPagesInner {}

impl Drop for SharedPagesInner {
    fn drop(&mut self) {
        // Safety: all guest address spaces that mapped these pages are destroyed
        // before the owning EmulatedVga drops, and Scanout holds its own Arc clone.
        unsafe { super::phys_mm::free_shared_pages(self.base, self.pages); }
    }
}

impl AsRef<[core::sync::atomic::AtomicU8]> for SharedPagesInner {
    fn as_ref(&self) -> &[core::sync::atomic::AtomicU8] {
        let bytes = self.pages * crate::PAGE_SIZE;
        unsafe { core::slice::from_raw_parts(self.base.as_ptr().cast(), bytes) }
    }
}

/// Reference-counted shared RAM owned by a process (e.g. VGA registers + VRAM)
/// and borrowed by the scanout service while foreground. Freed cleanly via
/// `phys_mm::free_shared_pages` once both the process and scanout drop it.
#[derive(Clone)]
pub struct SharedPages(alloc::sync::Arc<SharedPagesInner>);

impl SharedPages {
    pub(crate) fn allocate(pages: usize) -> Self {
        let base = super::phys_mm::alloc_shared_pages(pages);
        Self(alloc::sync::Arc::new(SharedPagesInner { base, pages }))
    }

    pub(crate) fn bytes(&self) -> &[core::sync::atomic::AtomicU8] {
        self.0.as_ref().as_ref()
    }

    pub(crate) fn words(&self) -> &[core::sync::atomic::AtomicU32] {
        let count = self.0.pages * (crate::PAGE_SIZE / 4);
        // Safety: `self.0.base` is page-aligned (4096-byte aligned) and owns `self.0.pages` pages.
        unsafe { core::slice::from_raw_parts(self.0.base.as_ptr().cast(), count) }
    }

    pub(crate) fn memory(&self) -> ::vga::memory::Memory<'_> {
        ::vga::memory::Memory::from_bytes(self.bytes())
    }

    pub(crate) fn read_u8(&self, offset: usize) -> u8 {
        let mut b = [0u8; 1];
        self.memory().range(offset, 1).copy_to(&mut b);
        b[0]
    }

    pub(crate) fn write_u8(&self, offset: usize, val: u8) {
        self.memory().range(offset, 1).copy_from(&[val]);
    }

    pub(crate) fn read_u16(&self, offset: usize) -> u16 {
        let mut b = [0u8; 2];
        self.memory().range(offset, 2).copy_to(&mut b);
        u16::from_le_bytes(b)
    }

    pub(crate) fn write_u16(&self, offset: usize, val: u16) {
        self.memory().range(offset, 2).copy_from(&val.to_le_bytes());
    }

    pub(crate) fn read_u32(&self, offset: usize) -> u32 {
        let mut b = [0u8; 4];
        self.memory().range(offset, 4).copy_to(&mut b);
        u32::from_le_bytes(b)
    }

    pub(crate) fn write_u32(&self, offset: usize, val: u32) {
        self.memory().range(offset, 4).copy_from(&val.to_le_bytes());
    }

    pub(crate) fn copy_from(&self, offset: usize, dst: &mut [u8]) {
        self.memory().range(offset, dst.len()).copy_to(dst);
    }

    pub(crate) fn copy_to(&self, offset: usize, src: &[u8]) {
        self.memory().range(offset, src.len()).copy_from(src);
    }

    pub(crate) fn shared_memory(&self) -> ::vga::memory::SharedMemory {
        ::vga::memory::SharedMemory::new(self.0.clone())
    }

    pub(crate) fn register_file(&self) -> ::vga::registers::RegisterFile {
        ::vga::registers::RegisterFile::from_mapped(self.0.clone())
    }

    pub(crate) fn map_ro(&self, machine: &mut impl Core, page: usize, pages: usize) {
        assert!(pages <= self.0.pages);
        let base = self.0.base;
        unsafe { map_shared_ro_pages(machine, page, base, pages); }
    }

    pub(crate) fn map(
        &self, machine: &mut impl Core, page: usize, pages: usize, accessible: bool,
    ) {
        assert!(pages <= self.0.pages);
        let base = self.0.base;
        unsafe {
            if accessible {
                map_shared_pages(machine, page, base, pages);
            } else {
                map_protected_shared_pages(machine, page, base, pages);
            }
        }
    }

    pub(crate) fn map_range(
        &self, machine: &mut impl Core, page_offset: usize, count: usize,
    ) {
        assert!(page_offset + count <= self.0.pages);
        let base = unsafe { core::ptr::NonNull::new_unchecked(self.0.base.as_ptr().add(page_offset * 4096)) };
        unsafe { map_shared_pages(machine, page_offset, base, count); }
    }

    pub(crate) fn map_slice(
        &self, machine: &mut impl Core, src_page: usize, dst_vpage: usize, count: usize,
    ) {
        assert!(src_page + count <= self.0.pages);
        let base = unsafe { core::ptr::NonNull::new_unchecked(self.0.base.as_ptr().add(src_page * 4096)) };
        unsafe { map_shared_pages(machine, dst_vpage, base, count); }
    }
}

/// Uniquely owned 8 KiB (2-page) kernel-aliased communication buffer for a
/// process:
/// - Page 0 (`base + 0..4096`): Ring-1 ↔ Ring-3 IPC transfer buffer.
/// - Page 1 (`base + 4096..8192`): Ring-3 trap handler stack + top `Regs` slot.
///
/// Mapped at whatever page-aligned VA each Ring-3 runtime exports (no fixed VA).
pub struct CommPages {
    base: core::ptr::NonNull<u8>,
}

unsafe impl Send for CommPages {}
unsafe impl Sync for CommPages {}

impl CommPages {
    pub(crate) fn allocate() -> Self {
        let base = super::phys_mm::alloc_shared_pages(2);
        unsafe { core::ptr::write_bytes(base.as_ptr(), 0, 2 * crate::PAGE_SIZE); }
        Self { base }
    }

    pub(crate) fn map_both(&self, machine: &mut impl Core, vpage: usize) {
        unsafe { map_shared_pages(machine, vpage, self.base, 2); }
    }

    pub(crate) fn map_ipc(&self, machine: &mut impl Core, vpage: usize) {
        unsafe { map_shared_pages(machine, vpage, self.base, 1); }
    }

    pub(crate) fn ipc_ptr(&self) -> *mut [u8; crate::PAGE_SIZE] {
        self.base.as_ptr().cast()
    }

    pub(crate) fn trap_regs_mut(&mut self) -> &mut arch_abi::Regs {
        let off = crate::PAGE_SIZE + crate::PAGE_SIZE - arch_abi::trap_config::REGS_FRAME_STACK_SIZE as usize;
        unsafe { &mut *(self.base.as_ptr().add(off).cast::<arch_abi::Regs>()) }
    }
}

impl Drop for CommPages {
    fn drop(&mut self) {
        unsafe { super::phys_mm::free_shared_pages(self.base, 2); }
    }
}

#[thread_local]
static ACTIVE_IPC: core::cell::Cell<*mut [u8; crate::PAGE_SIZE]> =
    core::cell::Cell::new(core::ptr::null_mut());

pub(crate) fn set_active_ipc(ptr: *mut [u8; crate::PAGE_SIZE]) -> *mut [u8; crate::PAGE_SIZE] {
    ACTIVE_IPC.replace(ptr)
}

pub(crate) fn active_ipc<A: Core>(_machine: &mut A) -> &mut [u8; crate::PAGE_SIZE] {
    let ptr = ACTIVE_IPC.get();
    assert!(!ptr.is_null(), "memory::ipc called with no active CommPages");
    unsafe { &mut *ptr }
}

/// Borrow shared allocation pages into a user view. Ownership remains with the
/// allocation; allocation and mapping are separate architecture mechanisms.
/// # Safety
/// The allocation must outlive all aliases; synchronize access with user code.
pub(crate) unsafe fn map_shared_pages<A: Core>(machine: &mut A, vpage: usize,
    base: core::ptr::NonNull<u8>, count: usize)
{
    unsafe { map_shared_backing(machine, vpage, base, count, Attributes::EXECUTABLE, Access::ReadWrite); }
}

/// Borrow immutable shared pages (e.g. a page-aligned ROM image) into a user
/// view as read-only + executable.
/// # Safety
/// The backing must be page-aligned and outlive all user mappings.
pub(crate) unsafe fn map_shared_ro_pages<A: Core>(machine: &mut A, vpage: usize,
    base: core::ptr::NonNull<u8>, count: usize)
{
    unsafe { map_shared_backing(machine, vpage, base, count, Attributes::EXECUTABLE, Access::ReadOnly); }
}

/// Reserve a user's virtual range with borrowed device backing. Native user
/// execution cannot access the backing through this range.
/// # Safety
/// The allocation must outlive the mappings.
unsafe fn map_protected_shared_pages<A: Core>(machine: &mut A, vpage: usize,
    base: core::ptr::NonNull<u8>, count: usize)
{
    unsafe { map_shared_backing(machine, vpage, base, count, Attributes::default(), Access::None); }
}

unsafe fn map_shared_backing<A: Core>(machine: &mut A, vpage: usize,
    base: core::ptr::NonNull<u8>, count: usize, attributes: Attributes,
    access: Access,
)
{
    let start = arch_abi::UserPage::new((vpage as u64).checked_mul(4096).expect("mapping address overflow")).unwrap();
    if count != 0 { start.offset(count - 1).unwrap(); }
    let mut entries = [PageMapping::borrowed(PhysicalFrame::ZERO, Access::None, Attributes::default()); 64];
    for first in (0..count).step_by(entries.len()) {
        let length = (count - first).min(entries.len());
        let batch = &mut entries[..length];
        for (offset, entry) in batch.iter_mut().enumerate() {
            let index = first + offset;
            let pointer = unsafe { core::ptr::NonNull::new_unchecked(base.as_ptr().add(index * 4096)) };
            let frame = unsafe { physical_frame(pointer) };
            *entry = PageMapping::borrowed(frame, access, attributes);
        }
        super::memory::install(machine, start.offset(first).unwrap(), batch).expect("cannot map shared backing");
    }
}

/// # Safety
/// The pointer names a live, resident, page-aligned shared allocation.
pub(crate) unsafe fn physical_frame(base: core::ptr::NonNull<u8>) -> arch_abi::mapping::PhysicalFrame {
    #[cfg(target_arch = "x86")]
    let frame = crate::arch::kernel_frame(base.as_ptr() as usize);
    #[cfg(not(target_arch = "x86"))]
    let frame = super::phys_mm::direct_frame(base);
    arch_abi::mapping::PhysicalFrame::new(frame).unwrap()
}

/// Used by the native multicore scheduler after ownership handoffs.
pub(crate) fn refresh_kernel_mappings() {
    #[cfg(target_arch = "x86")]
    crate::arch::refresh_kernel_mappings();
    #[cfg(not(target_arch = "x86"))]
    panic!("native kernel mapping synchronization is unavailable on this platform");
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct FramebufferMapPolicy {
    pub mode: arch_abi::KernelMapMode,
    pub slow: bool,
    pub wide: bool,
}

/// One policy for boot and runtime physical framebuffers.
pub(crate) fn framebuffer_map_policy() -> FramebufferMapPolicy {
    #[cfg(target_arch = "x86")]
    {
        let cpu = crate::arch::cpu_capabilities();
        let hypervisor = cpu.hypervisor();
        let qemu_tcg = cpu.qemu_tcg();
        let wc = crate::arch::wc_pat_enabled();
        let mode = if wc && !qemu_tcg { arch_abi::KernelMapMode::WriteCombine }
            else { arch_abi::KernelMapMode::Uncached };
        FramebufferMapPolicy {
            mode,
            slow: qemu_tcg,
            // The wide blitter needs SSE2, not merely PAT support.
            wide: wc && cpu.sse2() && !hypervisor,
        }
    }
    #[cfg(not(target_arch = "x86"))]
    panic!("physical framebuffer policy is unavailable on this platform");
}


/// Copy bytes from resident physical RAM, independently of the active user space.
/// The caller keeps the frame alive and synchronizes accesses to its contents.
pub(crate) fn read_physical_frame(page: u64, offset: usize, bytes: &mut [u8]) {
    assert!(offset <= crate::PAGE_SIZE && bytes.len() <= crate::PAGE_SIZE - offset);
    #[cfg(target_arch = "x86")]
    {
        let base = page * crate::PAGE_SIZE as u64 + offset as u64;
        if (bytes.as_ptr() as usize) >= crate::arch::KERNEL_BASE {
            assert!(crate::arch::copy_from_physical(base, bytes));
        } else {
            let mut tmp = [0u8; 1024];
            let mut done = 0;
            while done < bytes.len() {
                let n = (bytes.len() - done).min(tmp.len());
                assert!(crate::arch::copy_from_physical(base + done as u64, &mut tmp[..n]));
                bytes[done..done + n].copy_from_slice(&tmp[..n]);
                done += n;
            }
        }
    }
    #[cfg(not(target_arch = "x86"))]
    unsafe {
        core::ptr::copy_nonoverlapping(
            super::phys_mm::direct_pointer(page).add(offset), bytes.as_mut_ptr(), bytes.len());
    }
}

/// Copy bytes into resident physical RAM. Same lifetime and synchronization
/// requirements as read_physical_frame.
pub(crate) fn write_physical_frame(page: u64, offset: usize, bytes: &[u8]) {
    assert!(offset <= crate::PAGE_SIZE && bytes.len() <= crate::PAGE_SIZE - offset);
    #[cfg(target_arch = "x86")]
    {
        let base = page * crate::PAGE_SIZE as u64 + offset as u64;
        if (bytes.as_ptr() as usize) >= crate::arch::KERNEL_BASE {
            assert!(crate::arch::copy_to_physical(base, bytes));
        } else {
            let mut tmp = [0u8; 1024];
            let mut done = 0;
            while done < bytes.len() {
                let n = (bytes.len() - done).min(tmp.len());
                tmp[..n].copy_from_slice(&bytes[done..done + n]);
                assert!(crate::arch::copy_to_physical(base + done as u64, &tmp[..n]));
                done += n;
            }
        }
    }
    #[cfg(not(target_arch = "x86"))]
    unsafe {
        core::ptr::copy_nonoverlapping(
            bytes.as_ptr(), super::phys_mm::direct_pointer(page).add(offset), bytes.len());
    }
}

static FRAME_LAYOUT: spin::Once<&'static FrameLayout> = spin::Once::new();
static FRAME_OWNERSHIP: spin::Once<FrameOwnership> = spin::Once::new();

/// Initialize the physical frame allocator and `FrameOwnership` refcount table.
pub fn init_phys(
    layout: &'static FrameLayout,
    ownership: FrameOwnership,
    occupied: &[core::ops::Range<u64>],
) {
    FRAME_LAYOUT.call_once(|| layout);
    let _ = FRAME_OWNERSHIP.call_once(|| ownership);
    super::phys_mm::bootstrap(layout, ownership, occupied);
}
