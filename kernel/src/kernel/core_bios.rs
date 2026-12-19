//! Private native video-BIOS execution environment.
//!
//! DOS always runs the Rust substitute BIOS. Native video firmware executes
//! only in this kernel-owned persistent workspace, synchronously servicing
//! operations on a move-only `NativeVga`.

#![forbid(unsafe_code)]

use arch_abi::eflags;
use crate::{Core, Regs, Vcpu};
use instruction::IoSize;
use alloc::vec::Vec;

const CONVENTIONAL_PAGES: usize = 0xa0000 / crate::PAGE_SIZE;
const SCRATCH_BYTES: usize = 0x20000;

struct NativeMemory {
    scratch_base: usize,
    conventional_pages: usize,
}

impl NativeMemory {
    #[cfg_attr(not(target_arch = "x86"), allow(dead_code))]
    fn new(conventional_pages: usize) -> Option<Self> {
        let end = conventional_pages * crate::PAGE_SIZE;
        // The stub and stack occupy the first segment and BIOS buffers the second.
        let scratch_base = end.checked_sub(SCRATCH_BYTES)? & !0xffff;
        (scratch_base >= 0x10000).then_some(Self { scratch_base, conventional_pages })
    }
}

static NATIVE_MEMORY: spin::Once<Option<NativeMemory>> = spin::Once::new();

#[cfg_attr(not(target_arch = "x86"), allow(dead_code))]
pub(crate) fn set_native_memory(conventional_pages: usize) {
    NATIVE_MEMORY.call_once(|| NativeMemory::new(conventional_pages));
}

fn native_memory() -> Option<&'static NativeMemory> {
    NATIVE_MEMORY.get()?.as_ref()
}

#[cfg(test)]
mod native_memory_tests {
    use super::NativeMemory;

    #[test]
    fn private_scratch_fits_below_the_first_firmware_page() {
        assert_eq!(NativeMemory::new(0x9f).unwrap().scratch_base, 0x70000);
        assert_eq!(NativeMemory::new(0x80).unwrap().scratch_base, 0x60000);
        assert_eq!(NativeMemory::new(0x70).unwrap().scratch_base, 0x50000);
        assert_eq!(NativeMemory::new(0xa0).unwrap().scratch_base, 0x80000);
        assert!(NativeMemory::new(0x20).is_none());
    }
}

fn scratch_base() -> usize {
    native_memory().expect("native BIOS scratch layout").scratch_base
}

fn prepare_bios_int10(scratch: &crate::kernel::memory::SharedPages, regs: &mut Regs) {
    let base = scratch_base();
    scratch.copy_to(0, &[0xCD, 0x10, 0xCD, 0x31]);
    *regs = Regs::empty();
    regs.frame = crate::Frame64 {
        rip: 0,
        cs: (base >> 4) as u64,
        // VM, virtual IF, real IF, and kernel IOPL.
        rflags: u64::from(eflags::VM_FLAG | eflags::VIF_FLAG | eflags::IF_FLAG
            | (1 << eflags::IOPL_SHIFT) | eflags::FIXED_ONE),
        rsp: 0xF000,
        ss: (base >> 4) as u64,
    };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BiosError {
    NoNativeBios,
    Rejected(u16),
    InvalidStateSize,
    InvalidFrame,
    UnexpectedEvent,
}

impl compact_fmt::Format for BiosError {
    fn format(
        &self,
        out: &mut dyn compact_fmt::Write,
        _: compact_fmt::FormatSpec,
    ) -> compact_fmt::Result {
        match *self {
            Self::NoNativeBios => out.write_str("NoNativeBios"),
            Self::Rejected(code) => compact_fmt::write!(out, "Rejected({:#x})", code),
            Self::InvalidStateSize => out.write_str("InvalidStateSize"),
            Self::InvalidFrame => out.write_str("InvalidFrame"),
            Self::UnexpectedEvent => out.write_str("UnexpectedEvent"),
        }
    }
}

/// Short-lived controller checkpoint produced by VBE 4F04h. Its layout belongs
/// to the machine's video BIOS. It may bracket destructive hardware inspection
/// but must never become runnable process state.
pub(crate) struct FirmwareCheckpoint(Vec<u8>);

/// Software VGA state owned by a DOS process (and borrowed by scanout while
/// foreground). Each process owns its own refcounted `SharedPages` for registers
/// and VRAM; switching processes never copies VRAM.
pub struct EmulatedVga {
    /// Stable device storage borrowed by the installed planar handler.
    pub(crate) planar: vga::registers::RegisterFile,
    /// Per-process refcounted shared VRAM backing (`VGA_USER_VRAM_BASE` / `SVGA_LFB_BASE`).
    pub(crate) vram: Option<crate::kernel::memory::SharedPages>,
    /// Per-process refcounted 4 KiB shared register page (`VGA_USER_REGS_BASE`).
    pub(crate) regs_page: Option<crate::kernel::memory::SharedPages>,
    /// Registers plus optional pre-materialization VRAM snapshot.
    pub state: vga::VgaState,
    /// Size of the active shared framebuffer mapping.
    pub svga_pages: usize,
    /// Pre-materialization SVGA framebuffer snapshot.
    pub(crate) svga_vram: Vec<u8>,
}

/// A VGA paired with an output target. Native VGA intrinsically owns physical
/// scanout, together with the process's register page, where DOS.DLL keeps
/// the VGA/VBE registers it programs through the display driver; an emulated
/// VGA targets a real, composited, hosted, or headless display.
#[allow(clippy::large_enum_variant)] // Inline output ownership avoids allocation on display handoff.
pub enum FullscreenVga {
    Native(crate::kernel::platform::NativeVga, crate::kernel::memory::SharedPages),
    Emulated(EmulatedVga, crate::kernel::display::Display),
}

/// VGA state stored by a DOS personality. A plain VGA participates in the
/// event-loop compositor; a fullscreen VGA owns the machine's output and is
/// the only state which can be handed from one foreground thread to another.
pub enum DosVideo {
    Vga(EmulatedVga),
    Fullscreen(FullscreenVga),
}

impl DosVideo {
    pub fn emulated(&self) -> Option<&EmulatedVga> {
        match self {
            Self::Vga(vga) | Self::Fullscreen(FullscreenVga::Emulated(vga, _)) => Some(vga),
            Self::Fullscreen(FullscreenVga::Native(..)) => None,
        }
    }

    pub fn emulated_mut(&mut self) -> Option<&mut EmulatedVga> {
        match self {
            Self::Vga(vga) | Self::Fullscreen(FullscreenVga::Emulated(vga, _)) => Some(vga),
            Self::Fullscreen(FullscreenVga::Native(..)) => None,
        }
    }

    pub fn native(&self) -> Option<&crate::kernel::platform::NativeVga> {
        match self {
            Self::Fullscreen(FullscreenVga::Native(native, _)) => Some(native),
            _ => None,
        }
    }

    pub fn native_mut(&mut self) -> Option<&mut crate::kernel::platform::NativeVga> {
        match self {
            Self::Fullscreen(FullscreenVga::Native(native, _)) => Some(native),
            _ => None,
        }
    }

    pub fn is_native(&self) -> bool { self.native().is_some() }

    /// The register page of a process that owns the physical display.
    pub(crate) fn native_registers(&self) -> Option<&crate::kernel::memory::SharedPages> {
        match self {
            Self::Fullscreen(FullscreenVga::Native(_, page)) => Some(page),
            _ => None,
        }
    }
    pub fn is_fullscreen(&self) -> bool { matches!(self, Self::Fullscreen(_)) }

    pub(crate) fn native_legacy_vga<A: Core>(&self, bios: &BiosDisplayWorkspace<A>) -> bool {
        matches!(self,
            Self::Fullscreen(FullscreenVga::Native(..))
                if bios.native_legacy_active())
    }

}

impl EmulatedVga {
    /// Construct the conventional initial PC text display image without
    /// publishing it into any particular guest address space.
    pub fn initial_mode3() -> Self { Self::from_state(vga::VgaState::new_mode3(), 0) }

    pub(crate) fn from_state(state: vga::VgaState, svga_pages: usize) -> Self {
        let planar = state.registers.share();
        Self { state, planar, vram: None, regs_page: None, svga_pages, svga_vram: Vec::new() }
    }

    pub(crate) fn vram_memory(&self) -> Option<vga::memory::Memory<'_>> {
        self.vram.as_ref().map(|v| v.memory())
    }

    pub(crate) fn shared_memory(&self) -> Option<vga::memory::SharedMemory> {
        self.vram.as_ref().map(|v| v.shared_memory())
    }

    pub(crate) fn clone_for_fork(&self) -> Self {
        let mut child = Self::from_state(self.state.clone(), self.svga_pages);
        if let Some(live) = self.vram_memory() {
            let state = &mut child.state;
            if state.planes.is_empty() {
                live.range(0, 4 * 0x10000).append_to(&mut state.planes);
            }
            if let Some(mode) = state.vbe_mode() {
                let bytes = (mode.framebuffer_bytes as usize).min(live.len());
                live.range(0, bytes).append_to(&mut child.svga_vram);
            }
        } else {
            child.svga_vram = self.svga_vram.clone();
        }
        child
    }
}

/// Runtime native-video firmware service. The object is always present so it
/// can flow through backend-independent scheduling code; only a native-BIOS
/// platform has an execution workspace inside it. The interior is deliberately
/// private and can only be opened by a [`VgaCap`](crate::kernel::platform::VgaCap).
pub struct BiosDisplayWorkspace<A: Core> {
    /// State of the one physical display. VBE state belongs here regardless
    /// of whether its implementation is GOP or a real-mode video BIOS.
    active: PhysicalVideoState,
    /// Optional real-mode firmware driver. It is an implementation detail of
    /// BIOS machines, never the owner of DOS-visible VBE state.
    native: Option<alloc::boxed::Box<NativeBiosWorkspace<A>>>,
}

enum BankedSource<'a> {
    Packed(&'a [u8]),
    Sized {
        width: usize,
        pixels: &'a [u8],
        row: &'a mut alloc::vec::Vec<u8>,
    },
}

/// Split a contiguous framebuffer span only at aperture boundaries, not rows.
fn banked_span(
    mut offset: usize,
    mut source: &[u8],
    window_size: usize,
    granularity: usize,
    mut copy: impl FnMut(u16, usize, &[u8]) -> Result<(), BiosError>,
) -> Result<(), BiosError> {
    while !source.is_empty() {
        let window_base = offset / window_size * window_size;
        let bank = u16::try_from(window_base / granularity)
            .map_err(|_| BiosError::InvalidFrame)?;
        let inside = offset - window_base;
        let count = source.len().min(window_size - inside);
        copy(bank, inside, &source[..count])?;
        source = &source[count..];
        offset += count;
    }
    Ok(())
}

#[cfg(test)]
mod banked_tests {
    use super::*;

    #[test]
    fn packed_canvas_copies_once_per_bank() {
        let source: Vec<u8> = (0..800 * 600 * 2).map(|i| (i * 37) as u8).collect();
        let mut output = alloc::vec![0; source.len()];
        let mut copies = 0;
        banked_span(0, &source, 65536, 4096, |bank, inside, bytes| {
            assert_eq!(usize::from(bank), copies * 16);
            assert_eq!(inside, 0);
            assert_eq!(bytes.len(), (source.len() - copies * 65536).min(65536));
            let offset = usize::from(bank) * 4096 + inside;
            output[offset..offset + bytes.len()].copy_from_slice(bytes);
            copies += 1;
            Ok(())
        }).unwrap();
        assert_eq!(copies, 15);
        assert_eq!(output, source);
    }

    #[test]
    fn bank_splits_preserve_unaligned_rgb888_rows_and_pitch_gaps() {
        let source: Vec<u8> = (0..321 * 3).map(|i| (i * 53) as u8).collect();
        let mut output = alloc::vec![0xEE; 70000];
        let mut expected = output.clone();
        for offset in [65533, 66533] {
            expected[offset..offset + source.len()].copy_from_slice(&source);
            banked_span(offset, &source, 65536, 4096, |bank, inside, bytes| {
                assert!(inside + bytes.len() <= 65536);
                let address = usize::from(bank) * 4096 + inside;
                output[address..address + bytes.len()].copy_from_slice(bytes);
                Ok(())
            }).unwrap();
        }
        assert_eq!(output, expected);
    }

    #[test]
    fn bank_copy_stops_on_failure() {
        let mut copies = 0;
        let result = banked_span(65535, &[1, 2, 3], 65536, 4096, |_, _, _| {
            copies += 1;
            Err(BiosError::Rejected(0x014F))
        });
        assert_eq!(result, Err(BiosError::Rejected(0x014F)));
        assert_eq!(copies, 1);
        assert_eq!(banked_span(65536, &[1], 65536, 1, |_, _, _| {
            panic!("unrepresentable bank must not be selected");
        }), Err(BiosError::InvalidFrame));
    }
}

enum BiosTransfer<'a> {
    None,
    Input(usize, &'a [u8]),
    Output(usize, &'a mut [u8]),
    InOut(usize, &'a mut [u8]),
}

#[repr(C, packed)]
#[derive(Clone, Copy, bytemuck::Pod, bytemuck::Zeroable)]
struct VbeControllerInfo {
    signature: [u8; 4],
    version: u16,
    oem_string: u32,
    capabilities: u32,
    video_modes: u32,
    total_memory: u16,
    reserved: [u8; 492],
}

#[repr(C, packed)]
#[derive(Clone, Copy, bytemuck::Pod, bytemuck::Zeroable)]
struct VbeModeInfo {
    attributes: u16,
    window_a_attributes: u8,
    window_b_attributes: u8,
    window_granularity_kb: u16,
    window_size_kb: u16,
    window_a_segment: u16,
    window_b_segment: u16,
    window_function: u32,
    banked_pitch: u16,
    width: u16,
    height: u16,
    character_width: u8,
    character_height: u8,
    planes: u8,
    bits_per_pixel: u8,
    banks: u8,
    memory_model: u8,
    bank_size_kb: u8,
    banked_image_pages: u8,
    reserved0: u8,
    red_mask_size: u8,
    red_position: u8,
    green_mask_size: u8,
    green_position: u8,
    blue_mask_size: u8,
    blue_position: u8,
    reserved_mask_size: u8,
    reserved_position: u8,
    direct_color_attributes: u8,
    physical_base: u32,
    offscreen_offset: u32,
    offscreen_kb: u16,
    linear_pitch: u16,
    banked_image_pages_v3: u8,
    linear_image_pages: u8,
    linear_red_mask_size: u8,
    linear_red_position: u8,
    linear_green_mask_size: u8,
    linear_green_position: u8,
    linear_blue_mask_size: u8,
    linear_blue_position: u8,
    linear_reserved_mask_size: u8,
    linear_reserved_position: u8,
    maximum_pixel_clock: u32,
    reserved1: [u8; 190],
}

const _: [(); 512] = [(); core::mem::size_of::<VbeControllerInfo>()];
const _: [(); 256] = [(); core::mem::size_of::<VbeModeInfo>()];

impl VbeControllerInfo {
    fn request() -> Self {
        let mut info: Self = bytemuck::Zeroable::zeroed();
        info.signature = *b"VBE2";
        info
    }

    fn bytes_mut(&mut self) -> &mut [u8] {
        bytemuck::bytes_of_mut(self)
    }
}

impl VbeModeInfo {
    fn empty() -> Self { bytemuck::Zeroable::zeroed() }

    fn bytes_mut(&mut self) -> &mut [u8] {
        bytemuck::bytes_of_mut(self)
    }
}

/// The one physical display in a VBE mode, as the driver programmed it. The
/// guest's VGA registers are DOS.DLL's; this is only what the card holds.
pub(crate) struct PhysicalVbeState {
    pub mode: crate::kernel::platform::VbeMode,
    /// The scanned-out mode: geometry, access path and framebuffer size.
    pub vbe: vga::VbeMode,
    pub pitch: u16,
    pub start: (u16, u16),
    pub bank: u16,
    /// The DAC loaded into the card, as 8-bit components.
    published: [u8; 768],
}

impl PhysicalVbeState {
    fn new(mode: crate::kernel::platform::VbeMode, request: u16) -> Self {
        let vga::Display::SvgaVbe { mode: vbe } = mode.display(request) else {
            unreachable!("a curated VBE mode is a VBE display")
        };
        // A mode set loads the standard palette.
        let published = vga::registers::RegisterFile::default().dac_rgb8();
        Self { mode, vbe, pitch: mode.pitch(request), start: (0, 0), bank: 0, published }
    }

    /// The entries of `current` that differ from the card's DAC.
    fn dirty_range(&self, current: &[u8; 768]) -> Option<core::ops::Range<u16>> {
        let differs = |i: &usize| current[i * 3..i * 3 + 3] != self.published[i * 3..i * 3 + 3];
        let first = (0..256).find(differs)?;
        let last = (0..256).rev().find(differs)?;
        Some(first as u16..last as u16 + 1)
    }

    /// Describe the programmed display as guest registers.
    fn describe(&self, registers: &vga::registers::Registers) {
        registers.set_display(vga::Display::SvgaVbe { mode: self.vbe });
        registers.svga.logical_pitch.set(self.pitch);
        let _ = registers.vbe_window(Some(self.bank));
        let _ = registers.vbe_set_display_start(self.start.0, self.start.1);
        assert!(registers.set_dac_width(8));
        for (index, rgb) in self.published.chunks_exact(3).enumerate() {
            registers.set_dac_entry(index as u8, [rgb[0], rgb[1], rgb[2]]);
        }
    }
}

enum PhysicalVideoState { Legacy, Vbe(PhysicalVbeState) }

struct NativeBiosWorkspace<A: Core> {
    /// Persistent firmware view, used only for native video-ROM calls.
    bios_vcpu: Vcpu<A>,
    scratch: crate::kernel::memory::SharedPages,
    fx: A::Fx,
    modes: Vec<crate::kernel::platform::VbeMode>,
    state_bytes: Option<usize>,
    state_probed: bool,
    nvidia_workarounds: bool,
}

impl<A: Core> BiosDisplayWorkspace<A> {
    pub fn new(machine: &mut A) -> Self {
        let native = (crate::kernel::platform::get().firmware
            == crate::kernel::platform::Firmware::NativeBios)
            .then(|| NativeBiosWorkspace::new(machine).map(alloc::boxed::Box::new)).flatten();
        Self { active: PhysicalVideoState::Legacy, native }
    }

    /// Immutable, sanitized mode catalogue discovered at boot. Consulting it
    /// does not operate the adapter and therefore requires no live `VgaCap`.
    pub fn curated_mode(&self, number: u16) -> Option<crate::kernel::platform::VbeMode> {
        self.native.as_ref()?.mode(number)
    }

    pub fn curated_modes(&self) -> Option<&[crate::kernel::platform::VbeMode]> {
        Some(self.native.as_ref()?.modes())
    }

    pub(crate) fn native_legacy_active(&self) -> bool {
        matches!(self.active, PhysicalVideoState::Legacy)
    }

    pub(crate) fn vbe_state(&self) -> Option<&PhysicalVbeState> {
        match &self.active { PhysicalVideoState::Vbe(state) => Some(state), _ => None }
    }

    /// Load the card's DAC from the owning process's registers, sending only
    /// the entries that changed.
    pub(crate) fn load_palette(
        &mut self,
        machine: &mut A,
        display: &mut crate::kernel::platform::VgaCap,
        registers: &vga::registers::Registers,
    ) -> Result<(), BiosError> {
        let BiosDisplayWorkspace { active, native } = self;
        let PhysicalVideoState::Vbe(state) = active else { return Err(BiosError::Rejected(0x014F)) };
        if !state.mode.palette_capable() { return Ok(()); }
        let current = registers.dac_rgb8();
        let Some(range) = state.dirty_range(&current) else { return Ok(()) };
        native.as_mut().ok_or(BiosError::NoNativeBios)?
            .push_palette(machine, display, state, range, &current)
    }

    /// Describe the physical display as guest registers: the state a new
    /// owner inherits when the hardware state wins.
    pub(crate) fn describe(&self, registers: &vga::registers::Registers) {
        match &self.active {
            PhysicalVideoState::Legacy => registers.set_display(vga::Display::Vga),
            PhysicalVideoState::Vbe(state) => state.describe(registers),
        }
    }

    fn mark_legacy(&mut self) { self.active = PhysicalVideoState::Legacy; }

    fn mark_vbe(&mut self, mode: crate::kernel::platform::VbeMode, request: u16) {
        self.active = PhysicalVideoState::Vbe(PhysicalVbeState::new(mode, request));
    }
}

impl<A: Core> NativeBiosWorkspace<A> {
    /// Build the persistent real-mode driver address space from the original
    /// firmware view and park it outside every personality.
    fn new(machine: &mut A) -> Option<Self> {
        let memory = native_memory()?;
        use crate::kernel::memory::{map_physical, reset};

        // Firmware outside this address space sees the same IVT, BDA and EBDA.
        map_physical(machine, 0, 1, 0, 0);
        reset(machine, 1, memory.conventional_pages - 1);
        let scratch = crate::kernel::memory::SharedPages::allocate(SCRATCH_BYTES / crate::PAGE_SIZE);
        scratch.map(machine, memory.scratch_base / crate::PAGE_SIZE, SCRATCH_BYTES / crate::PAGE_SIZE, true);

        // Keep the EBDA and other firmware storage at the top of conventional RAM live.
        let first = memory.conventional_pages;
        map_physical(machine, first, CONVENTIONAL_PAGES - first, first as u64, 0);
        // Preserve the physical VGA aperture, ROM and firmware-reserved RAM.
        // Hardware decoding and protection determine their actual permissions.
        map_physical(machine, CONVENTIONAL_PAGES, 0x60, CONVENTIONAL_PAGES as u64,
            arch_abi::MAP_PHYS_CACHE_DISABLE);
        let mut bios_space = A::AddressSpace::default();
        crate::kernel::memory::fork(machine, &mut bios_space);
        machine.free_user_pages();

        Some(Self {
            bios_vcpu: Vcpu::new(Regs::empty(), bios_space),
            scratch,
            fx: machine.clean_fx_template(),
            modes: Vec::new(),
            state_bytes: None,
            state_probed: false,
            nvidia_workarounds: false,
        })
    }

    fn state_buffer() -> usize { scratch_base() + 0x10000 }
    const MAX_STATE_BYTES: usize = 0x10000;
    // Hardware, DAC and extended-controller state. BIOS data-area state is
    // deliberately excluded: it persists in the native driver's address
    // space, while each DOS personality owns its independent substitute BDA.
    const STATE_COMPONENTS: u64 = 0x000D;

    /// Probe VBE's chipset-independent full controller save/restore service.
    /// Framebuffer memory is deliberately not part of 4F04h; it remains
    /// display-owner data in `VgaState`.
    fn probe_state_size(
        &mut self,
        machine: &mut A,
        display: &crate::kernel::platform::VgaCap,
    ) -> Option<usize> {
        if crate::kernel::platform::get().firmware
            != crate::kernel::platform::Firmware::NativeBios
        {
            return None;
        }
        let mut regs = Regs::empty();
        regs.rax = 0x4F04;
        regs.rcx = Self::STATE_COMPONENTS;
        regs.rdx = 0;
        self.call_buffer(machine, display, &mut regs, BiosTransfer::None).ok()?;
        if regs.rax as u16 != 0x004F { return None; }
        let bytes = usize::from(regs.rbx as u16).checked_mul(64)?;
        (bytes != 0 && bytes <= Self::MAX_STATE_BYTES).then_some(bytes)
    }

    /// Save all firmware-visible controller state. Failure means the caller
    /// should retain its direct-register fallback; it is not a fatal display
    /// error because many plain VGA BIOSes predate VBE.
    fn checkpoint(
        &mut self,
        machine: &mut A,
        display: &crate::kernel::platform::VgaCap,
    ) -> Option<FirmwareCheckpoint> {
        if !self.state_probed {
            self.state_bytes = self.probe_state_size(machine, display);
            self.state_probed = true;
        }
        let bytes = self.state_bytes?;
        let mut regs = Regs::empty();
        let mut state = alloc::vec![0; bytes];
        regs.rax = 0x4F04;
        regs.rcx = Self::STATE_COMPONENTS;
        regs.rdx = 1;
        regs.es = (Self::state_buffer() >> 4) as u64;
        regs.rbx = (Self::state_buffer() & 0xF) as u64;
        self.call_buffer(
            machine,
            display,
            &mut regs,
            BiosTransfer::InOut(Self::state_buffer(), &mut state),
        ).ok()?;
        (regs.rax as u16 == 0x004F).then_some(FirmwareCheckpoint(state))
    }

    /// Restore a blob returned by [`checkpoint`](Self::checkpoint). The blob
    /// exists only long enough to undo destructive inspection of the adapter;
    /// it is never retained as process state.
    fn restore_checkpoint(
        &mut self,
        machine: &mut A,
        display: &crate::kernel::platform::VgaCap,
        state: &FirmwareCheckpoint,
    ) -> Result<(), BiosError> {
        if state.0.is_empty() || state.0.len() > Self::MAX_STATE_BYTES {
            return Err(BiosError::InvalidStateSize);
        }
        let mut regs = Regs::empty();
        regs.rax = 0x4F04;
        regs.rcx = Self::STATE_COMPONENTS;
        regs.rdx = 2;
        regs.es = (Self::state_buffer() >> 4) as u64;
        regs.rbx = (Self::state_buffer() & 0xF) as u64;
        self.call_buffer(
            machine,
            display,
            &mut regs,
            BiosTransfer::Input(Self::state_buffer(), &state.0),
        )?;
        let status = regs.rax as u16;
        if status == 0x004F { Ok(()) } else { Err(BiosError::Rejected(status)) }
    }

    /// Inspired by NEWAX's Detect_Supported_Nvidia (Marco Pistella): CR3B
    /// must actually affect the firmware's reported pitch. Restore the register,
    /// lock and index even if the second firmware call fails. When 4F06 is
    /// missing, additionally require G80-style register write protection.
    fn detect_nvidia(&mut self, machine: &mut A, cap: &crate::kernel::platform::VgaCap) -> bool {
        use crate::kernel::drivers::nvidia_vga as nv;
        if !nv::primary_nvidia(machine) { return false; }
        let mut before = Regs::empty();
        before.rax = 0x4F06;
        before.rbx = 1;
        if self.call_buffer(machine, cap, &mut before, BiosTransfer::None).is_err() { return false; }
        let port = nv::crtc_port(cap);
        let index = crate::kernel::portio::inb(port);
        let lock = nv::read(cap, port, 0x3F);
        nv::write(cap, port, 0x3F, 0x57);
        let old = nv::read(cap, port, 0x3B);
        let probe = if old == 1 { 2 } else { 1 };
        nv::write(cap, port, 0x3F, 0x08);
        nv::write(cap, port, 0x3B, probe);
        let protected = nv::read(cap, port, 0x3B) == old;
        nv::write(cap, port, 0x3F, 0x57);
        nv::write(cap, port, 0x3B, probe);
        let writable = nv::read(cap, port, 0x3B) == probe;
        let supported = if before.rax as u16 == 0x004F {
            let mut after = Regs::empty();
            after.rax = 0x4F06;
            after.rbx = 1;
            self.call_buffer(machine, cap, &mut after, BiosTransfer::None).is_ok()
                && after.rax as u16 == 0x004F && after.rbx as u16 != before.rbx as u16
        } else { protected };
        nv::write(cap, port, 0x3F, 0x57);
        nv::write(cap, port, 0x3B, old);
        nv::write(cap, port, 0x3F, lock);
        crate::kernel::portio::outb(port, index);
        supported && writable
    }

    /// The private firmware BDA must describe EGAFIX's final mode too. The DOS
    /// personality maintains its own BDA separately, after this operation.
    fn fix_legacy_bda(&mut self, _machine: &mut A, mode: u8) {
        let mode = match mode & 0x7F { 0 => 1, 2 => 3, 5 => 4, 0x0F => 0x10, m => m };
        let cols: u16 = if matches!(mode, 1 | 4 | 0x0D) { 40 } else { 80 };
        let page_size: u16 = match mode { 1 => 0x800, 3 => 0x1000, 0x10 => 0x8000, _ => 0x4000 };
        crate::kernel::platform::write_physical_frame(0, 0x449, &[mode]);
        crate::kernel::platform::write_physical_frame(0, 0x44A, &cols.to_le_bytes());
        crate::kernel::platform::write_physical_frame(0, 0x44C, &page_size.to_le_bytes());
        crate::kernel::platform::write_physical_frame(0, 0x484, &[24]);
        if mode == 0x10 {
            crate::kernel::platform::write_physical_frame(0, 0x485, &14u16.to_le_bytes());
        }
    }

    /// Set a legacy (00h..FFh) or VBE (100h and above) mode through the
    /// machine's own video BIOS. This is a regular
    /// synchronous Rust call: the stopped guest's address space and FPU state
    /// are restored before it returns. The ROM runs in its isolated persistent
    /// driver address space, so guest memory remains unreachable while the
    /// firmware's own BDA and scratch state remain coherent with native VGA.
    /// Execute a guest-requested native mode set. `request` retains VBE's LFB
    /// bit. Firmware applies the operation, then the RetroOS shadow becomes
    /// authoritative for the resulting VBE state.
    fn set_mode_request(
        &mut self,
        machine: &mut A,
        bios_display: &mut crate::kernel::platform::VgaCap,
        request: u16,
    ) -> Result<(), BiosError> {
        if crate::kernel::platform::get().firmware
            != crate::kernel::platform::Firmware::NativeBios
        {
            return Err(BiosError::NoNativeBios);
        }

        let number = request & 0x3FFF;
        if number <= 0xFF {
            let mut regs = Regs::empty();
            // EGAFIX 0.08 (Gael Cathelin): initialize a working VGA mode,
            // then reconstruct the requested CGA/EGA mode on affected NVIDIA.
            use crate::kernel::drivers::nvidia_vga as nv;
            let fallback = self.nvidia_workarounds.then(|| nv::legacy_base(number as u8)).flatten();
            regs.rax = u64::from(fallback.map_or(number, u16::from));
            self.call_buffer(machine, bios_display, &mut regs, BiosTransfer::None)?;
            if fallback.is_some() {
                nv::finish_legacy(bios_display, number as u8);
                self.fix_legacy_bda(machine, number as u8);
            }
            if self.nvidia_workarounds { nv::reset_start(bios_display); }
            return Ok(());
        }
        let Some(_mode) = self.mode(number) else {
            return Err(BiosError::Rejected(0x014F));
        };
        let mut regs = Regs::empty();
        regs.rax = 0x4F02;
        regs.rbx = u64::from(request);
        self.call_buffer(machine, bios_display, &mut regs, BiosTransfer::None)?;
        let status = regs.rax as u16;
        if status == 0x004F {
            if self.nvidia_workarounds {
                crate::kernel::drivers::nvidia_vga::reset_start(bios_display);
            }
            Ok(())
        } else {
            crate::compact_println!("VBE: physical mode set returned {:#x}", status);
            Err(BiosError::Rejected(status))
        }
    }

    /// Scan out from pixel `x`, line `y` of the programmed pitch.
    fn display_start(
        &mut self,
        machine: &mut A,
        display: &mut crate::kernel::platform::VgaCap,
        state: &mut PhysicalVbeState,
        (x, y): (u16, u16),
        wait: bool,
    ) -> Result<(), BiosError> {
        let offset = state.vbe.start_offset(state.pitch, x, y).ok_or(BiosError::InvalidFrame)?;
        if self.nvidia_workarounds {
            // NEWAX's display-start replacement: firmware is bypassed.
            if !crate::kernel::drivers::nvidia_vga::set_start(display, offset, wait) {
                return Err(BiosError::InvalidFrame);
            }
        } else {
            let mut regs = Regs::empty();
            regs.rax = 0x4F07;
            regs.rbx = if wait { 0x80 } else { 0 };
            regs.rcx = u64::from(x);
            regs.rdx = u64::from(y);
            self.call_buffer(machine, display, &mut regs, BiosTransfer::None)?;
            let status = regs.rax as u16;
            if status != 0x004F { return Err(BiosError::Rejected(status)); }
        }
        state.start = (x, y);
        Ok(())
    }

    /// Program a logical scan line of `pitch` bytes. Returns the pitch the
    /// card actually uses.
    fn scan_line(
        &mut self,
        machine: &mut A,
        display: &mut crate::kernel::platform::VgaCap,
        state: &mut PhysicalVbeState,
        pitch: u16,
    ) -> Result<u16, BiosError> {
        if self.nvidia_workarounds {
            use crate::kernel::drivers::nvidia_vga as nv;
            let (pitch, _) = nvidia_scan_line(state.vbe, state.pitch, 2, pitch)
                .ok_or(BiosError::InvalidFrame)?;
            // The start address is in bytes, so it moves with the pitch.
            let offset = state.vbe.start_offset(pitch, state.start.0, state.start.1)
                .ok_or(BiosError::InvalidFrame)?;
            nv::set_pitch(display, pitch);
            if !nv::set_start(display, offset, false) {
                return Err(BiosError::InvalidFrame);
            }
            state.pitch = pitch;
            return Ok(pitch);
        }
        state.vbe.scan_line_pitch(pitch, true).ok_or(BiosError::InvalidFrame)?;
        let mut regs = Regs::empty();
        regs.rax = 0x4F06;
        regs.rbx = 2;
        regs.rcx = u64::from(pitch);
        self.call_buffer(machine, display, &mut regs, BiosTransfer::None)?;
        let status = regs.rax as u16;
        if status != 0x004F { return Err(BiosError::Rejected(status)); }
        let programmed = regs.rbx as u16;
        state.vbe.scan_line_pitch(programmed, true).ok_or(BiosError::InvalidFrame)?;
        state.pitch = programmed;
        Ok(programmed)
    }

    /// Map 64 KiB bank `bank` of the framebuffer at the A000h window.
    fn window(
        &mut self,
        machine: &mut A,
        display: &mut crate::kernel::platform::VgaCap,
        state: &mut PhysicalVbeState,
        bank: u16,
    ) -> Result<(), BiosError> {
        if state.vbe.linear { return Err(BiosError::Rejected(0x014F)); }
        if u32::from(bank) * 0x10000 >= state.mode.framebuffer_bytes {
            return Err(BiosError::InvalidFrame);
        }
        if state.mode.window_segment == 0 && state.mode.physical_base != 0 {
            let physical = u64::from(state.mode.physical_base) + u64::from(bank) * 64 * 1024;
            crate::kernel::memory::map_physical(machine,
                0xA0000 >> 12,
                0x10,
                physical >> 12,
                arch_abi::MAP_PHYS_CACHE_DISABLE | arch_abi::MAP_PHYS_FOREIGN,
            );
        } else {
            let granularity = state.mode.window_granularity_kb;
            if granularity == 0 { return Err(BiosError::InvalidFrame); }
            let physical_bank = bank.checked_mul(64)
                .map(|offset_kb| offset_kb / granularity)
                .ok_or(BiosError::InvalidFrame)?;
            let mut regs = Regs::empty();
            regs.rax = 0x4F05;
            regs.rbx = 0;
            regs.rdx = u64::from(physical_bank);
            self.call_buffer(machine, display, &mut regs, BiosTransfer::None)?;
            let status = regs.rax as u16;
            if status != 0x004F { return Err(BiosError::Rejected(status)); }
        }
        state.bank = bank;
        Ok(())
    }

    pub fn mode(&self, number: u16) -> Option<crate::kernel::platform::VbeMode> {
        self.modes.iter().copied().find(|mode| mode.number == number)
    }

    pub fn modes(&self) -> &[crate::kernel::platform::VbeMode] { &self.modes }

    fn set_bank(
        &mut self,
        machine: &mut A,
        display: &mut crate::kernel::platform::VgaCap,
        bank: u16,
    ) -> Result<(), BiosError> {
        let mut regs = self.bios_vcpu.regs;
        machine.switch_fx(&mut self.fx);
        let caller_space = machine.activate(core::mem::take(&mut self.bios_vcpu.space));
        let io = crate::kernel::io_policy::bios_display(display);
        let completed = call_bank(machine, &self.scratch, &mut regs, bank, &io);
        machine.switch_fx(&mut self.fx);
        self.bios_vcpu.space = machine.activate(caller_space);
        completed
    }

    /// Load DAC entries `range` of `rgb` (8-bit components) into the card,
    /// which is programmed with 6-bit components.
    fn push_palette(
        &mut self,
        machine: &mut A,
        display: &mut crate::kernel::platform::VgaCap,
        state: &mut PhysicalVbeState,
        range: core::ops::Range<u16>,
        rgb: &[u8; 768],
    ) -> Result<(), BiosError> {
        let bytes = usize::from(range.start) * 3..usize::from(range.end) * 3;
        let mut physical: alloc::vec::Vec<u8> = rgb[bytes.clone()].chunks_exact(3)
            .flat_map(|c| [c[2] >> 2, c[1] >> 2, c[0] >> 2, 0])
            .collect();
        let physical_dac = state.mode.vga_compatible
            && matches!(state.mode.format, crate::kernel::display::FormatSpec::Indexed8);
        if physical_dac {
            crate::kernel::drivers::vga_hw::set_vbe_palette(display, range.start as u8, &physical);
        } else {
            let mut regs = Regs::empty();
            regs.rax = 0x4F09;
            regs.rbx = 0;
            regs.rcx = u64::from(range.end - range.start);
            regs.rdx = u64::from(range.start);
            if let Err(error) = self.palette_call(machine, display, &mut regs, Some(&mut physical), true, true) {
                crate::compact_println!("VBE: physical palette write failed: {:?}", error);
                return Err(error);
            }
        }
        state.published[bytes.clone()].copy_from_slice(&rgb[bytes]);
        Ok(())
    }

    /// Execute a native video-BIOS palette call with an optional caller buffer.
    /// The ROM can only address its private real-mode workspace, so protected-
    /// mode DOS buffers are bounced through the reserved native transfer buffer. `offset_in_di`
    /// selects VBE's ES:DI convention; legacy AH=10h uses ES:DX.
    fn palette_call(
        &mut self,
        machine: &mut A,
        display: &mut crate::kernel::platform::VgaCap,
        caller: &mut Regs,
        buffer: Option<&mut [u8]>,
        copy_to_bios: bool,
        offset_in_di: bool,
    ) -> Result<(), BiosError> {
        if crate::kernel::platform::get().firmware
            != crate::kernel::platform::Firmware::NativeBios
        {
            return Err(BiosError::NoNativeBios);
        }
        let len = buffer.as_ref().map_or(0, |b| b.len());
        if len > Self::MAX_STATE_BYTES {
            return Err(BiosError::InvalidStateSize);
        }

        let input = [caller.rax, caller.rbx, caller.rcx, caller.rdx];
        let mut regs = Regs::empty();
        regs.rax = input[0];
        regs.rbx = input[1];
        regs.rcx = input[2];
        regs.rdx = input[3];
        if len != 0 {
            regs.es = (Self::state_buffer() >> 4) as u64;
            if offset_in_di {
                regs.rdi = (Self::state_buffer() & 0xF) as u64;
            } else {
                regs.rdx = (Self::state_buffer() & 0xF) as u64;
            }
        }
        let transfer = match buffer {
            Some(buffer) if copy_to_bios => BiosTransfer::Input(Self::state_buffer(), buffer),
            Some(buffer) => BiosTransfer::Output(Self::state_buffer(), buffer),
            None => BiosTransfer::None,
        };
        self.call_buffer(machine, display, &mut regs, transfer)?;

        // VBE reports status in AX. Legacy AH=10h/AL=15h additionally returns
        // one DAC entry in DH/CH/CL. Do not leak the bounce-buffer offset back
        // through DX/DI for pointer-bearing calls.
        caller.rax = regs.rax;
        if input[0] as u16 == 0x4F09 && regs.rax as u16 != 0x004F {
            return Err(BiosError::Rejected(regs.rax as u16));
        }
        if input[0] as u16 == 0x1015 {
            caller.rcx = regs.rcx;
            caller.rdx = regs.rdx;
        }
        Ok(())
    }

    /// Execute INT 10h AH=11h in the native BIOS workspace. User-font calls
    /// carry their glyph buffer in ES:BP, so the guest pointer is bounced into
    /// the workspace just like palette tables, but with the font convention.
    fn font_call(
        &mut self,
        machine: &mut A,
        display: &mut crate::kernel::platform::VgaCap,
        caller: &mut Regs,
        font: Option<&[u8]>,
    ) -> Result<(), BiosError> {
        if crate::kernel::platform::get().firmware
            != crate::kernel::platform::Firmware::NativeBios
        {
            return Err(BiosError::NoNativeBios);
        }
        let len = font.map_or(0, <[u8]>::len);
        if len > Self::MAX_STATE_BYTES {
            return Err(BiosError::InvalidStateSize);
        }
        let input = [caller.rax, caller.rbx, caller.rcx, caller.rdx];
        let mut regs = Regs::empty();
        regs.rax = input[0];
        regs.rbx = input[1];
        regs.rcx = input[2];
        regs.rdx = input[3];
        let transfer = if let Some(font) = font {
            regs.es = (Self::state_buffer() >> 4) as u64;
            regs.rbp = (Self::state_buffer() & 0xF) as u64;
            BiosTransfer::Input(Self::state_buffer(), font)
        } else {
            BiosTransfer::None
        };
        self.call_buffer(machine, display, &mut regs, transfer)?;
        caller.rax = regs.rax;
        Ok(())
    }

    /// Publish a compact packed shadow through a VBE bank window. The native
    /// BIOS workspace already owns the live VGA state, so keep that persistent
    /// workspace active for the whole frame; only 4F05 itself repeats.
    fn present_banked(
        &mut self,
        machine: &mut A,
        display: &mut crate::kernel::platform::VgaCap,
        mode: crate::kernel::platform::VbeMode,
        bank_state: &mut u16,
        shadow_height: usize,
        shadow: &[u8],
    ) -> Result<usize, BiosError> {
        self.present_banked_source(
            machine,
            display,
            mode,
            bank_state,
            shadow_height,
            BankedSource::Packed(shadow),
            None,
            false,
        )
    }

    fn present_banked_packed(
        &mut self,
        machine: &mut A,
        display: &mut crate::kernel::platform::VgaCap,
        mode: crate::kernel::platform::VbeMode,
        bank_state: &mut u16,
        source: crate::kernel::display::PackedSource<'_>,
        clear_bars: bool,
    ) -> Result<usize, BiosError> {
        let crate::kernel::display::PackedSource { width, height, pixels, row } = source;
        self.present_banked_source(
            machine,
            display,
            mode,
            bank_state,
            height,
            BankedSource::Sized { width, pixels, row },
            None,
            clear_bars,
        )
    }

    #[allow(clippy::too_many_arguments)] // Hardware capabilities, bank state, and source stay distinct.
    fn present_banked_packed_regions(
        &mut self,
        machine: &mut A,
        display: &mut crate::kernel::platform::VgaCap,
        mode: crate::kernel::platform::VbeMode,
        bank_state: &mut u16,
        width: usize,
        height: usize,
        pixels: &[u8],
        regions: &[crate::kernel::gui::Rect],
    ) -> Result<usize, BiosError> {
        let mut row = alloc::vec::Vec::new();
        self.present_banked_source(
            machine,
            display,
            mode,
            bank_state,
            height,
            BankedSource::Sized { width, pixels, row: &mut row },
            Some(regions),
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn present_banked_source(
        &mut self,
        machine: &mut A,
        display: &mut crate::kernel::platform::VgaCap,
        mode: crate::kernel::platform::VbeMode,
        bank_state: &mut u16,
        shadow_height: usize,
        mut source: BankedSource<'_>,
        regions: Option<&[crate::kernel::gui::Rect]>,
        clear_bars: bool,
    ) -> Result<usize, BiosError> {
        let crate::kernel::display::FormatSpec::Packed(rgb) = mode.format else {
            return Err(BiosError::InvalidFrame);
        };
        let panel_w = usize::from(mode.width);
        let panel_h = usize::from(mode.height);
        let (out_w, out_h) = match &source {
            BankedSource::Packed(_) => crate::kernel::display::fit_vga(panel_w, panel_h),
            BankedSource::Sized { width, .. } => crate::kernel::display::native_output_size(
                panel_w, panel_h, *width, shadow_height,
            ),
        };
        let shadow_width = out_w;
        let step = usize::from(rgb.bytes_per_pixel);
        let row_bytes = shadow_width.checked_mul(step).ok_or(BiosError::InvalidFrame)?;
        let needed = row_bytes.checked_mul(shadow_height).ok_or(BiosError::InvalidFrame)?;
        let pitch = usize::from(mode.pitch);
        let granularity = usize::from(mode.window_granularity_kb) * 1024;
        let window_size = usize::from(mode.window_size_kb) * 1024;
        let source_valid = match &source {
            BankedSource::Packed(shadow) => shadow.len() >= needed,
            BankedSource::Sized { width, pixels, .. } => *width != 0
                && pixels.len() >= width.saturating_mul(shadow_height).saturating_mul(step),
        };
        if shadow_height == 0 || !source_valid
            || shadow_width > panel_w || row_bytes > pitch
            || granularity == 0 || window_size == 0 || window_size % granularity != 0
            || mode.window_segment == 0
        {
            return Err(BiosError::InvalidFrame);
        }

        let aperture = crate::kernel::drivers::vga_hw::banked_framebuffer(
            display, mode.window_segment, window_size,
        ).ok_or(BiosError::InvalidFrame)?;
        machine.switch_fx(&mut self.fx);
        let caller_space = machine.activate(core::mem::take(&mut self.bios_vcpu.space));
        let io = crate::kernel::io_policy::bios_display(display);

        let result = (|| {
            let bx = (panel_w - out_w) / 2;
            let by = (panel_h - out_h) / 2;
            let (ybase, yrem) = (out_h / shadow_height, out_h % shadow_height);
            let mut current_bank = None;
            let mut write_span = |machine: &mut A, offset, bytes: &[u8]| {
                banked_span(offset, bytes, window_size, granularity, |bank, inside, chunk| {
                    if current_bank != Some(bank) {
                        let bank_sample = crate::kernel::osd_profile::Sample::start(machine);
                        let mut regs = self.bios_vcpu.regs;
                        call_bank(machine, &self.scratch, &mut regs, bank, &io)?;
                        bank_sample.finish(machine, crate::kernel::osd_profile::Stage::Bank, 0);
                        *bank_state = bank;
                        current_bank = Some(bank);
                    }
                    let copy_sample = crate::kernel::osd_profile::Sample::start(machine);
                    aperture.write(inside, chunk);
                    copy_sample.finish(machine, crate::kernel::osd_profile::Stage::Copy, chunk.len() / step);
                    Ok(())
                })
            };

            // Geometry changes can expose pixels left by a larger picture.
            // Clear only the margins, staging one black row rather than a
            // panel-sized image, and keep all bank changes in this workspace.
            if clear_bars && (out_w, out_h) != (panel_w, panel_h) {
                let black = alloc::vec![0u8; panel_w * step];
                for y in 0..panel_h {
                    if y < by || y >= by + out_h {
                        write_span(machine, y * pitch, &black)?;
                    } else {
                        if bx != 0 { write_span(machine, y * pitch, &black[..bx * step])?; }
                        let right = bx + out_w;
                        if right < panel_w {
                            write_span(machine, y * pitch + right * step,
                                &black[..(panel_w - right) * step])?;
                        }
                    }
                }
            }

            // A compositor canvas already matches the selected mode. Copy
            // only its changed row spans; `banked_span` splits a row if it
            // crosses an aperture boundary and preserves the current bank
            // across adjacent rows and rectangles.
            if let Some(regions) = regions {
                let BankedSource::Sized { width, pixels, .. } = &source else {
                    return Err(BiosError::InvalidFrame);
                };
                if *width != panel_w || shadow_height != panel_h {
                    return Err(BiosError::InvalidFrame);
                }
                let mut copied = 0usize;
                for rect in regions {
                    let x0 = rect.x.max(0) as usize;
                    let y0 = rect.y.max(0) as usize;
                    let x1 = (i64::from(rect.x) + i64::from(rect.width))
                        .clamp(0, panel_w as i64) as usize;
                    let y1 = (i64::from(rect.y) + i64::from(rect.height))
                        .clamp(0, panel_h as i64) as usize;
                    if x0 >= x1 || y0 >= y1 {
                        continue;
                    }
                    let bytes = (x1 - x0) * step;
                    for y in y0..y1 {
                        let source_at = (y * panel_w + x0) * step;
                        write_span(
                            machine,
                            y * pitch + x0 * step,
                            &pixels[source_at..source_at + bytes],
                        )?;
                    }
                    copied += (x1 - x0) * (y1 - y0);
                }
                return Ok(copied);
            }

            // A matching packed canvas is one span, just like linear present.
            // For 800x600 RGB565 this is 15 aperture copies, not 600 row copies
            // plus another 14 splits at bank boundaries.
            let contiguous = match &source {
                BankedSource::Packed(pixels) => Some(*pixels),
                BankedSource::Sized { width, pixels, .. } if *width == out_w => Some(*pixels),
                _ => None,
            };
            if pitch == row_bytes && shadow_height == out_h
                && let Some(pixels) = contiguous
            {
                write_span(machine, by * pitch + bx * step, &pixels[..needed])?;
                return Ok(out_w * out_h);
            }

            let mut oy = 0usize;
            let mut yerr = 0usize;

            for sy in 0..shadow_height {
                yerr += yrem;
                let carry = usize::from(yerr >= shadow_height);
                let rows = ybase + carry;
                yerr -= carry * shadow_height;
                let src = match &mut source {
                    BankedSource::Packed(shadow) =>
                        &shadow[sy * row_bytes..(sy + 1) * row_bytes],
                    BankedSource::Sized { width, pixels, row } => {
                        let src = &pixels[sy * *width * step..(sy + 1) * *width * step];
                        if *width == out_w {
                            src
                        } else {
                            let pack_sample = crate::kernel::osd_profile::Sample::start(machine);
                            row.resize(row_bytes, 0);
                            if !crate::kernel::display::stretch_packed_row(src, row, out_w, step) {
                                return Err(BiosError::InvalidFrame);
                            }
                            pack_sample.finish(machine, crate::kernel::osd_profile::Stage::Pack, out_w);
                            &row[..row_bytes]
                        }
                    }
                };
                for _ in 0..rows {
                    write_span(machine, (by + oy) * pitch + bx * step, src)?;
                    oy += 1;
                }
            }
            Ok(out_w * out_h)
        })();

        machine.switch_fx(&mut self.fx);
        self.bios_vcpu.space = machine.activate(caller_space);
        result
    }

    /// Enumerate the native ROM's VBE modes and choose a conservative packed
    /// display for the host monitor. Discovery does not change the current mode.
    fn discover_vbe(
        &mut self,
        machine: &mut A,
        bios_display: &crate::kernel::platform::VgaCap,
    ) -> Option<crate::kernel::platform::VbeDisplayMode> {
        if crate::kernel::platform::get().firmware
            != crate::kernel::platform::Firmware::NativeBios
        {
            return None;
        }
        self.nvidia_workarounds = self.detect_nvidia(machine, bios_display);
        if self.nvidia_workarounds {
            crate::compact_println!("VGA: NVIDIA EGAFIX legacy modes + NEWAX VBE pitch/panning enabled");
        }
        self.state_bytes = self.probe_state_size(machine, bios_display);
        self.state_probed = true;
        if let Some(bytes) = self.state_bytes {
            crate::compact_println!("VGA: VBE 4F04 capture checkpoint available ({} bytes)", bytes);
        } else if crate::kernel::platform::get().vga_readback {
            crate::compact_println!("VGA: VBE 4F04 unavailable — using Cirrus CR22/24/26 readbacks");
        } else {
            crate::compact_println!("VGA: WARNING no VBE state service or Cirrus readbacks — full process VGA restore NOT supported");
        }
        let info_address = scratch_base() + 0x1000;
        let mode_info_address = scratch_base() + 0x1200;

        let mut info = VbeControllerInfo::request();
        let mut regs = Regs::empty();
        regs.rax = 0x4F00;
        regs.es = (info_address >> 4) as u64;
        regs.rdi = (info_address & 0xF) as u64;
        self.call_buffer(
            machine,
            bios_display,
            &mut regs,
            BiosTransfer::InOut(info_address, info.bytes_mut()),
        ).ok()?;
        if regs.rax as u16 != 0x004F {
            return None;
        }
        let far = info.video_modes;
        let list = usize::from((far >> 16) as u16) * 16 + usize::from(far as u16);
        let mut raw_modes = [0u8; 1024];
        self.read_workspace(machine, list, &mut raw_modes);

        let mut candidates = Vec::new();
        for raw in raw_modes.chunks_exact(2) {
            let number = u16::from_le_bytes([raw[0], raw[1]]);
            if number == 0xFFFF {
                break;
            }
            let mut regs = Regs::empty();
            let mut info = VbeModeInfo::empty();
            regs.rax = 0x4F01;
            regs.rcx = u64::from(number);
            regs.es = (mode_info_address >> 4) as u64;
            regs.rdi = (mode_info_address & 0xF) as u64;
            self.call_buffer(
                machine,
                bios_display,
                &mut regs,
                BiosTransfer::InOut(mode_info_address, info.bytes_mut()),
            ).ok()?;
            if regs.rax as u16 == 0x004F
                && let Some(mode) = parse_vbe_mode(&info, number)
            {
                candidates.push(mode);
            }
        }

        // The OSD needs a useful packed high-resolution surface. Within that
        // class an LFB is strictly preferable to a bank window; only after the
        // publication mechanism is chosen do we minimize framebuffer traffic.
        // An indexed 8-bit mode never displaces a packed high-resolution mode.
        // Prefer the smallest mode that can contain every legacy VGA source.
        // Text scanout is 720 pixels wide because VGA repeats the ninth glyph
        // column; choosing a 640-wide VBE mode makes the direct scanout reject
        // that frame and leaves the freshly cleared OSD surface black. In the
        // usual VBE catalogue this selects 800x600, while still avoiding the
        // needless traffic of a 1024x768 surface on an old uncached LFB.
        self.modes = candidates;
        let selected = self.modes.iter().copied()
            .filter(|m| matches!(m.format, crate::kernel::display::FormatSpec::Packed(_)))
            .filter(|m| m.width >= 720 && m.height >= 480)
            .min_by_key(|m| (
                m.physical_base == 0,
                u32::from(m.pitch) * u32::from(m.height),
            ))
            .or_else(|| self.modes.iter().copied()
                .filter(|m| matches!(m.format, crate::kernel::display::FormatSpec::Packed(_)))
                .min_by_key(|m| (
                    m.physical_base == 0,
                    u32::from(m.pitch) * u32::from(m.height),
                )));

        let selected = selected.map(|mode| {
            crate::kernel::platform::VbeDisplayMode::try_from_bios_mode(mode)
                .unwrap_or_else(|| lib::compact_panic!(
                    "BIOS selected unusable VBE display mode {:#x}", mode.number
                ))
        });
        crate::compact_println!("VBE: {} available modes (* selected)", self.modes.len());
        for mode in &self.modes {
            crate::compact_println!(
                "VBE: {} {:#05x} {}x{}x{} pitch={} format={:?} phys={:#010x} bank={:04x}:{}K/{}K",
                if selected.is_some_and(|selected| selected.mode() == *mode) { '*' } else { ' ' },
                mode.number,
                mode.width,
                mode.height,
                mode.bits_per_pixel,
                mode.pitch,
                mode.format,
                mode.physical_base,
                mode.window_segment,
                mode.window_granularity_kb,
                mode.window_size_kb,
            );
        }
        selected
    }

    fn copy_to_workspace(&self, address: usize, buffer: &[u8]) {
        let sb = scratch_base();
        if address >= sb && address + buffer.len() <= sb + SCRATCH_BYTES {
            self.scratch.copy_to(address - sb, buffer);
        } else {
            let mut off = 0;
            while off < buffer.len() {
                let a = address + off;
                let pg = (a >> 12) as u64;
                let pg_off = a & 0xFFF;
                let n = (4096 - pg_off).min(buffer.len() - off);
                crate::kernel::platform::write_physical_frame(pg, pg_off, &buffer[off..off + n]);
                off += n;
            }
        }
    }

    fn copy_from_workspace(&self, address: usize, buffer: &mut [u8]) {
        let sb = scratch_base();
        if address >= sb && address + buffer.len() <= sb + SCRATCH_BYTES {
            self.scratch.copy_from(address - sb, buffer);
        } else {
            let mut off = 0;
            while off < buffer.len() {
                let a = address + off;
                let pg = (a >> 12) as u64;
                let pg_off = a & 0xFFF;
                let n = (4096 - pg_off).min(buffer.len() - off);
                crate::kernel::platform::read_physical_frame(pg, pg_off, &mut buffer[off..off + n]);
                off += n;
            }
        }
    }

    fn call_buffer(
        &mut self,
        machine: &mut A,
        bios_display: &crate::kernel::platform::VgaCap,
        regs: &mut Regs,
        mut transfer: BiosTransfer<'_>,
    ) -> Result<(), BiosError> {
        machine.switch_fx(&mut self.fx);
        let caller_space = machine.activate(core::mem::take(&mut self.bios_vcpu.space));
        let request = *regs;
        prepare_bios_int10(&self.scratch, regs);
        let frame = regs.frame;
        *regs = request;
        regs.frame = frame;
        match &transfer {
            BiosTransfer::Input(address, buffer) => self.copy_to_workspace(*address, buffer),
            BiosTransfer::InOut(address, buffer) => self.copy_to_workspace(*address, buffer),
            BiosTransfer::None | BiosTransfer::Output(..) => {}
        }
        let io = crate::kernel::io_policy::bios_display(bios_display);
        let mut mem = crate::kernel::gp_monitor::NativeBiosMem {
            scratch_base: scratch_base(),
            scratch_bytes: SCRATCH_BYTES,
            scratch: &self.scratch,
        };
        let completed = run_bios_int10(machine, regs, &io, &mut mem);
        if completed.is_ok() {
            match &mut transfer {
                BiosTransfer::Output(address, buffer) | BiosTransfer::InOut(address, buffer) => {
                    self.copy_from_workspace(*address, buffer);
                }
                BiosTransfer::None | BiosTransfer::Input(..) => {}
            }
        }
        machine.switch_fx(&mut self.fx);
        self.bios_vcpu.space = machine.activate(caller_space);
        completed
    }

    fn read_workspace(&mut self, _machine: &mut A, address: usize, output: &mut [u8]) {
        self.copy_from_workspace(address, output);
    }

}

/// Physical-display operations require the state-free VGA capability. The
/// BIOS display object owns the active Legacy/VBE state; its optional native
/// workspace is only the isolated real-mode execution engine.
impl crate::kernel::platform::VgaCap {
    fn bios<'a, A: Core>(
        &self,
        bios: &'a mut BiosDisplayWorkspace<A>,
    ) -> Result<&'a mut NativeBiosWorkspace<A>, BiosError> {
        bios.native.as_deref_mut().ok_or(BiosError::NoNativeBios)
    }

    fn bios_ref<'a, A: Core>(
        &self,
        bios: &'a BiosDisplayWorkspace<A>,
    ) -> Result<&'a NativeBiosWorkspace<A>, BiosError> {
        bios.native.as_deref().ok_or(BiosError::NoNativeBios)
    }

    pub fn bios_mode<A: Core>(
        &self,
        bios: &BiosDisplayWorkspace<A>,
        number: u16,
    ) -> Option<crate::kernel::platform::VbeMode> {
        self.bios_ref(bios).ok()?.mode(number)
    }

    pub fn bios_modes<'a, A: Core>(
        &self,
        bios: &'a BiosDisplayWorkspace<A>,
    ) -> Option<&'a [crate::kernel::platform::VbeMode]> {
        Some(self.bios_ref(bios).ok()?.modes())
    }

    pub(crate) fn bios_checkpoint<A: Core>(
        &self,
        machine: &mut A,
        bios: &mut BiosDisplayWorkspace<A>,
    ) -> Option<FirmwareCheckpoint> {
        self.bios(bios).ok()?.checkpoint(machine, self)
    }

    pub(crate) fn bios_restore_checkpoint<A: Core>(
        &self,
        machine: &mut A,
        bios: &mut BiosDisplayWorkspace<A>,
        state: &FirmwareCheckpoint,
    ) {
        self.bios(bios)
            .and_then(|bios| bios.restore_checkpoint(machine, self, state))
            .unwrap_or_else(|error| lib::compact_panic!(
                "native video BIOS failed to restore capture checkpoint: {:?}", error,
            ));
    }

    pub fn bios_set_mode<A: Core>(
        &mut self,
        machine: &mut A,
        bios: &mut BiosDisplayWorkspace<A>,
        mode: u16,
    ) {
        self.guest_bios_set_mode(machine, bios, mode)
            .unwrap_or_else(|error| lib::compact_panic!("native BIOS mode {:#x} failed: {:?}", mode, error))
    }

    pub fn bios_set_mode_request<A: Core>(
        &mut self,
        machine: &mut A,
        bios: &mut BiosDisplayWorkspace<A>,
        request: u16,
    ) {
        self.guest_bios_set_mode_request(machine, bios, request)
            .unwrap_or_else(|error| lib::compact_panic!("native BIOS mode request {:#x} failed: {:?}", request, error))
    }

    /// Guest INT 10h mode selection may legitimately be rejected by firmware.
    pub fn guest_bios_set_mode<A: Core>(
        &mut self,
        machine: &mut A,
        bios: &mut BiosDisplayWorkspace<A>,
        mode: u16,
    ) -> Result<(), BiosError> {
        self.guest_bios_set_mode_request(
            machine, bios, mode | if mode > 0xFF { 0x4000 } else { 0 },
        )
    }

    /// Guest VBE 4F02h preserves the complete request and reports failure in AX.
    pub fn guest_bios_set_mode_request<A: Core>(
        &mut self,
        machine: &mut A,
        bios: &mut BiosDisplayWorkspace<A>,
        request: u16,
    ) -> Result<(), BiosError> {
        let number = request & 0x3FFF;
        let mode = if number > 0xFF {
            Some(self.bios_ref(bios)?.mode(number).ok_or(BiosError::Rejected(0x014F))?)
        } else { None };
        self.bios(bios)?.set_mode_request(machine, self, request)?;
        match mode {
            Some(mode) => {
                bios.mark_vbe(mode, request);
                if matches!(mode.format, crate::kernel::display::FormatSpec::Indexed8)
                    || mode.programmable_ramp
                {
                    let BiosDisplayWorkspace { active, native } = bios;
                    let PhysicalVideoState::Vbe(state) = active else { unreachable!() };
                    let standard = state.published;
                    native.as_mut().ok_or(BiosError::NoNativeBios)?
                        .push_palette(machine, self, state, 0..256, &standard)?;
                }
            }
            None => bios.mark_legacy(),
        }
        Ok(())
    }

    pub fn bios_set_bank<A: Core>(
        &mut self,
        machine: &mut A,
        bios: &mut BiosDisplayWorkspace<A>,
        bank: u16,
    ) -> Result<(), BiosError> {
        self.bios(bios)?.set_bank(machine, self, bank)
    }

    /// The VBE state and firmware for an operation on the active VBE mode.
    fn vbe_op<A: Core, R>(
        &mut self,
        bios: &mut BiosDisplayWorkspace<A>,
        op: impl FnOnce(&mut Self, &mut NativeBiosWorkspace<A>, &mut PhysicalVbeState) -> Result<R, BiosError>,
    ) -> Result<R, BiosError> {
        let BiosDisplayWorkspace { active, native } = bios;
        let PhysicalVideoState::Vbe(state) = active else { return Err(BiosError::Rejected(0x014F)) };
        op(self, native.as_deref_mut().ok_or(BiosError::NoNativeBios)?, state)
    }

    pub(crate) fn display_window<A: Core>(
        &mut self, machine: &mut A, bios: &mut BiosDisplayWorkspace<A>, bank: u16,
    ) -> Result<(), BiosError> {
        self.vbe_op(bios, |display, native, state| native.window(machine, display, state, bank))
    }

    pub(crate) fn display_scan_line<A: Core>(
        &mut self, machine: &mut A, bios: &mut BiosDisplayWorkspace<A>, pitch: u16,
    ) -> Result<u16, BiosError> {
        self.vbe_op(bios, |display, native, state| native.scan_line(machine, display, state, pitch))
    }

    pub(crate) fn display_start<A: Core>(
        &mut self, machine: &mut A, bios: &mut BiosDisplayWorkspace<A>, start: (u16, u16), wait: bool,
    ) -> Result<(), BiosError> {
        self.vbe_op(bios, |display, native, state| native.display_start(machine, display, state, start, wait))
    }

    pub fn bios_palette_call<A: Core>(
        &mut self,
        machine: &mut A,
        bios: &mut BiosDisplayWorkspace<A>,
        caller: &mut Regs,
        buffer: Option<&mut [u8]>,
        copy_to_bios: bool,
        offset_in_di: bool,
    ) -> Result<(), BiosError> {
        self.bios(bios)?.palette_call(
            machine, self, caller, buffer, copy_to_bios, offset_in_di,
        )
    }

    pub fn bios_font_call<A: Core>(
        &mut self,
        machine: &mut A,
        bios: &mut BiosDisplayWorkspace<A>,
        caller: &mut Regs,
        font: Option<&[u8]>,
    ) -> Result<(), BiosError> {
        self.bios(bios)?.font_call(machine, self, caller, font)
    }

    pub fn bios_present<A: Core>(
        &mut self,
        machine: &mut A,
        bios: &mut BiosDisplayWorkspace<A>,
        mode: crate::kernel::platform::VbeMode,
        current_bank: &mut u16,
        shadow_height: usize,
        shadow: &[u8],
    ) -> Result<usize, BiosError> {
        self.bios(bios)?.present_banked(
            machine, self, mode, current_bank, shadow_height, shadow,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn bios_present_packed<A: Core>(
        &mut self,
        machine: &mut A,
        bios: &mut BiosDisplayWorkspace<A>,
        mode: crate::kernel::platform::VbeMode,
        current_bank: &mut u16,
        source: crate::kernel::display::PackedSource<'_>,
        clear_bars: bool,
    ) -> Result<usize, BiosError> {
        self.bios(bios)?.present_banked_packed(
            machine, self, mode, current_bank, source, clear_bars,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn bios_present_packed_regions<A: Core>(
        &mut self,
        machine: &mut A,
        bios: &mut BiosDisplayWorkspace<A>,
        mode: crate::kernel::platform::VbeMode,
        current_bank: &mut u16,
        width: usize,
        height: usize,
        pixels: &[u8],
        regions: &[crate::kernel::gui::Rect],
    ) -> Result<usize, BiosError> {
        self.bios(bios)?.present_banked_packed_regions(
            machine, self, mode, current_bank, width, height, pixels, regions,
        )
    }

    pub fn bios_discover_vbe<A: Core>(
        &self,
        machine: &mut A,
        bios: &mut BiosDisplayWorkspace<A>,
    ) -> Option<crate::kernel::platform::VbeDisplayMode> {
        self.bios(bios).ok()?.discover_vbe(machine, self)
    }
}

fn run_bios_int10<A: Core, M: crate::kernel::gp_monitor::BiosMem>(
    machine: &mut A,
    regs: &mut Regs,
    io: &arch_abi::IoPolicy,
    mem: &mut M,
) -> Result<(), BiosError> {
    run_bios(machine, regs, io, mem, |regs, event| {
        matches!(event, crate::KernelEvent::SoftInt(0x31))
            && usize::from(regs.code_seg()) == scratch_base() >> 4
            && regs.ip32() == 4
    })
}

fn run_bios<A: Core, M: crate::kernel::gp_monitor::BiosMem>(
    machine: &mut A,
    regs: &mut Regs,
    io: &arch_abi::IoPolicy,
    mem: &mut M,
    returned: impl Fn(&Regs, &crate::KernelEvent) -> bool,
) -> Result<(), BiosError> {
    crate::kernel::memory::service(machine);
    // The firmware has no ring-3 trap handler: every exception it raises comes
    // to `resolve_bios`, never to the caller's handler addresses.
    let caller_traps = machine.swap_user_trap_config(arch_abi::UserTrapConfig::default());
    let result = run_bios_loop(machine, regs, io, mem, returned);
    let _ = machine.swap_user_trap_config(caller_traps);
    result
}

fn run_bios_loop<A: Core, M: crate::kernel::gp_monitor::BiosMem>(
    machine: &mut A,
    regs: &mut Regs,
    io: &arch_abi::IoPolicy,
    mem: &mut M,
    returned: impl Fn(&Regs, &crate::KernelEvent) -> bool,
) -> Result<(), BiosError> {
    loop {
        let (event, supply) = machine.execute(regs, io, core::time::Duration::from_millis(10));
        crate::kernel::memory::replenish(machine, supply);
        let event = crate::kernel::gp_monitor::resolve_bios(machine, regs, event, mem);
        if returned(regs, &event) {
            return Ok(());
        }
        match event {
            // A hardware interrupt is merely a scheduling exit. The BIOS call
            // is deliberately non-interruptible at the Rust level, so drain the
            // Ring-0 IRQ bitmap before re-entering.
            crate::KernelEvent::Irq => crate::kernel::irq_dispatch::drain_hardware_irqs(),
            crate::KernelEvent::In { port, size } => {
                let (mask, value) = match size {
                    IoSize::Byte => (0xFF, u64::from(machine.inb(port))),
                    IoSize::Word => (0xFFFF, u64::from(machine.inw(port))),
                    IoSize::Dword => (0xFFFF_FFFF, u64::from(machine.inl(port))),
                };
                regs.rax = (regs.rax & !mask) | value;
            }
            crate::KernelEvent::Out { port, size } => match size {
                IoSize::Byte => machine.outb(port, regs.rax as u8),
                IoSize::Word => machine.outw(port, regs.rax as u16),
                IoSize::Dword => machine.outl(port, regs.rax as u32),
            },
            _ => {
                crate::compact_println!("Native BIOS: unexpected {} at {:04x}:{:08x}", crate::FmtEvent(event), regs.code_seg(), regs.ip32());
                return Err(BiosError::UnexpectedEvent);
            },
        }
    }
}

fn call_bank<A: Core>(
    machine: &mut A,
    scratch: &crate::kernel::memory::SharedPages,
    regs: &mut Regs,
    bank: u16,
    io: &arch_abi::IoPolicy,
) -> Result<(), BiosError> {
    prepare_bios_int10(scratch, regs);
    regs.rax = 0x4F05;
    regs.rbx = 0;
    regs.rdx = u64::from(bank);
    let mut mem = crate::kernel::gp_monitor::NativeBiosMem {
        scratch_base: scratch_base(),
        scratch_bytes: SCRATCH_BYTES,
        scratch,
    };
    run_bios_int10(machine, regs, io, &mut mem)?;
    let status = regs.rax as u16;
    if status == 0x004F { Ok(()) } else { Err(BiosError::Rejected(status)) }
}

/// NEWAX-inspired scanline service. Keep memory validation in RetroOS and
/// publish only the aligned, validated pitch to the NVIDIA registers. Returns
/// the pitch to program and the 4F06h result.
fn nvidia_scan_line(mode: vga::VbeMode, pitch: u16, subfn: u8, value: u16)
    -> Option<(u16, vga::ScanLine)>
{
    match subfn {
        0 | 2 => {
            let requested = mode.scan_line_pitch(value, subfn == 2)?;
            let pitch = crate::kernel::drivers::nvidia_vga::aligned_pitch(requested)?;
            if u32::from(pitch) * u32::from(mode.height) > mode.framebuffer_bytes {
                return None;
            }
            Some((pitch, mode.scan_line(pitch)))
        }
        1 => Some((pitch, mode.scan_line(pitch))),
        3 => {
            let max = (mode.framebuffer_bytes / u32::from(mode.height.max(1)))
                .min(u32::from(u16::MAX)) & !7;
            Some((pitch, mode.scan_line(mode.scan_line_pitch(max as u16, true)?)))
        }
        _ => None,
    }
}

fn parse_vbe_mode(
    info: &VbeModeInfo,
    number: u16,
) -> Option<crate::kernel::platform::VbeMode> {
    let attributes = info.attributes;
    let memory_model = info.memory_model;
    if attributes & 0x0019 != 0x0019 || !matches!(memory_model, 4 | 6) {
        return None;
    }
    let width = info.width;
    let height = info.height;
    let bpp = info.bits_per_pixel;
    let programmable_ramp = info.direct_color_attributes & 0x01 != 0;
    let physical_base_raw = info.physical_base;
    let linear = attributes & 0x0080 != 0 && physical_base_raw != 0;
    let physical_base = if linear { physical_base_raw } else { 0 };
    let banked_pitch = info.banked_pitch;
    let linear_pitch_raw = info.linear_pitch;
    let linear_pitch = if linear_pitch_raw != 0 { linear_pitch_raw } else { banked_pitch };
    let pitch = if linear { linear_pitch } else { banked_pitch };
    let linear_fields = [
        info.linear_red_position, info.linear_red_mask_size,
        info.linear_green_position, info.linear_green_mask_size,
        info.linear_blue_position, info.linear_blue_mask_size,
    ];
    let legacy_fields = [
        info.red_position, info.red_mask_size,
        info.green_position, info.green_mask_size,
        info.blue_position, info.blue_mask_size,
    ];
    let fields = if linear && linear_fields[1] != 0 { linear_fields } else { legacy_fields };
    let format = if memory_model == 4 && bpp == 8 {
        crate::kernel::display::FormatSpec::Indexed8
    } else {
        let format = crate::kernel::display::PixelFormat::from_rgb(
            bpp.div_ceil(8), fields,
        )?;
        let supported = match bpp {
            15 => crate::kernel::display::PixelFormat::RGB555,
            16 => crate::kernel::display::PixelFormat::RGB565,
            24 => crate::kernel::display::PixelFormat::RGB888,
            32 => crate::kernel::display::PixelFormat::NATIVE,
            _ => return None,
        };
        // The software OSD renderer deliberately implements only these
        // canonical packed layouts. An otherwise valid vendor-specific mask
        // is not a mode RetroOS can faithfully composite.
        if format != supported { return None; }
        crate::kernel::display::FormatSpec::Packed(format)
    };
    let bytes_per_pixel = match format {
        crate::kernel::display::FormatSpec::Packed(format) => format.bytes_per_pixel,
        crate::kernel::display::FormatSpec::Indexed8 => 1,
    };
    let window_segment = info.window_a_segment;
    let window_attributes = info.window_a_attributes;
    let window_granularity_kb = info.window_granularity_kb;
    let window_size_kb = info.window_size_kb;
    let banked_image_pages = info.banked_image_pages;
    let linear_image_pages = info.linear_image_pages;
    let banked_bytes = u32::from(banked_pitch)
        .checked_mul(u32::from(height))?
        .checked_mul(u32::from(banked_image_pages) + 1)?;
    let linear_bytes = u32::from(linear_pitch)
        .checked_mul(u32::from(height))?
        .checked_mul(u32::from(linear_image_pages) + 1)?;
    let framebuffer_bytes = banked_bytes.max(linear_bytes);
    if width == 0 || height == 0 || (physical_base == 0 && window_segment == 0)
        || (physical_base == 0
            && (window_attributes & 0x05 != 0x05
                || window_granularity_kb == 0 || window_size_kb == 0))
        || usize::from(banked_pitch) < usize::from(width) * usize::from(bytes_per_pixel)
        || usize::from(linear_pitch) < usize::from(width) * usize::from(bytes_per_pixel)
        || framebuffer_bytes as usize > 16 * 1024 * 1024
    {
        return None;
    }
    Some(crate::kernel::platform::VbeMode {
        number, vga_compatible: attributes & 0x0020 == 0,
        physical_base, width, height, pitch, banked_pitch, linear_pitch,
        bits_per_pixel: bpp, format, programmable_ramp,
        window_segment,
        window_granularity_kb,
        window_size_kb,
        banked_image_pages,
        linear_image_pages,
        framebuffer_bytes,
    })
}

#[cfg(test)]
mod nvidia_tests {
    use super::*;

    fn surface() -> vga::VbeMode {
        vga::VbeMode { number: 0x101, width: 640, height: 480, bpp: 8, linear: true,
            framebuffer_bytes: 640 * 480 * 2 }
    }

    #[test]
    fn mode_changes_keep_the_installed_register_page_and_fork_gets_its_own() {
        let device = EmulatedVga::initial_mode3();
        let installed = device.planar.share();
        assert!(installed.same_device(&device.state.registers));
        device.state.set_display(vga::Display::SvgaVbe { mode: surface() });
        assert_eq!(installed.enabled.get(), 0);
        assert_eq!(installed.vbe_mode(), Some(surface()));
        device.state.set_display(vga::Display::Vga);
        assert!(installed.same_device(&device.state.registers));
        assert_eq!(installed.enabled.get(), 1);
        let child = device.clone_for_fork();
        assert!(!installed.same_device(&child.planar));
        assert!(child.planar.same_device(&child.state.registers));
        child.planar.seq.set(2, 7);
        assert_ne!(installed.seq.get(2), 7);
    }

    #[test]
    fn pitch_is_aligned_and_bounded_by_complete_visible_frame() {
        let (pitch, result) = nvidia_scan_line(surface(), 640, 2, 641).unwrap();
        assert_eq!(pitch, 648);
        assert_eq!(result.bytes, 648);
        assert_eq!(result.lines, 948);
        assert!(nvidia_scan_line(surface(), 640, 2, 639).is_none());
        assert!(nvidia_scan_line(surface(), 640, 2, 1281).is_none());
        assert!(nvidia_scan_line(surface(), 640, 2, 65535).is_none());
        // A page flipped to the second image no longer fits at the wider pitch.
        assert!(surface().start_offset(648, 0, 480).is_none());
    }

    #[test]
    fn max_pitch_query_does_not_change_current_pitch() {
        let (pitch, result) = nvidia_scan_line(surface(), 640, 3, 0).unwrap();
        assert_eq!(pitch, 640);
        assert_eq!(result.bytes, 1280);
        assert_eq!(result.lines, 480);
        let (_, current) = nvidia_scan_line(surface(), pitch, 1, 0).unwrap();
        assert_eq!(current.bytes, 640);
        let rgb = vga::VbeMode { bpp: 32, framebuffer_bytes: 640 * 480 * 8, ..surface() };
        let (_, result) = nvidia_scan_line(rgb, 2560, 0, 641).unwrap();
        assert_eq!((result.bytes, result.pixels), (2568, 642));
    }

    #[test]
    fn page_flip_rejects_offscreen_and_overflow() {
        assert_eq!(surface().start_offset(640, 0, 480), Some(640 * 480));
        assert!(surface().start_offset(640, 1, 480).is_none());
        assert!(surface().start_offset(640, 0, 481).is_none());
        let huge = vga::VbeMode { bpp: 32, framebuffer_bytes: u32::MAX, ..surface() };
        assert!(huge.start_offset(65528, u16::MAX, u16::MAX).is_none());
    }
}
