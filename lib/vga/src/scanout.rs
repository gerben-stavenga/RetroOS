//! One scanout consumer, driven synchronously on CPU entry or asynchronously
//! by a media core. Only the consumer owns latches and the partial image.
use alloc::vec::Vec;
use crate::{beam::{Phase, Sequencer, Timing}, memory::{Memory, SharedMemory}, Frame, LegacyVgaState,
    Pal, PixelFormat, VgaMode, VgaState, SvgaState, dimensions, render_row_packed, PACKED_ROW_PADDING};

// Scanout observes address/panning latches and row fetches. Horizontal blank
// edges do not change its state and must not cause extra CPU wakeups.
const PHASES: &[Phase] = &[Phase::RetraceStart, Phase::RetraceEnd, Phase::FrameStart, Phase::RowStart];

pub enum Device { Legacy(LegacyVgaState), Vbe(SvgaState) }
impl From<&LegacyVgaState> for Device {
    fn from(value: &LegacyVgaState) -> Self { Self::Legacy(value.scanout_view()) }
}
impl From<&SvgaState> for Device {
    fn from(value: &SvgaState) -> Self { Self::Vbe(value.scanout_view()) }
}
impl From<&VgaState> for Device {
    fn from(value: &VgaState) -> Self {
        match value { VgaState::Legacy(v) => Self::from(&**v), VgaState::Vbe(v) => Self::from(&**v) }
    }
}
impl Device {
    fn timing(&self) -> Timing {
        match self {
            Self::Legacy(v) if v.svga.active.get() != 0 => v.svga.timing(),
            Self::Legacy(v) => Timing::from_registers(v.misc_output.get(), &v.seq.read(), &v.crtc.read()),
            Self::Vbe(v) => v.timing(),
        }
    }
    fn mode(&self) -> Option<VgaMode> {
        match self {
            Self::Legacy(v) => v.classify_mode(),
            Self::Vbe(v) => Some(VgaMode::LinearSvga { w: v.config.width, h: v.config.height,
                bpp: v.config.bits_per_pixel, pitch: v.logical_pitch.get() }),
        }
    }
}

pub struct Scanout {
    device: Device,
    beam: Sequencer,
    memory: SharedMemory,
    back: Vec<u8>,
    mode: Option<VgaMode>,
    pal: Pal,
    palette: [u8; 768],
    format: PixelFormat,
    collecting: bool,
    rows: usize,
    split: usize,
    last_ns: u64,
}
impl Scanout {
    pub fn new(device: impl Into<Device>, memory: impl Into<SharedMemory>, format: PixelFormat, now: u64) -> Self {
        let device = device.into();
        let timing = device.timing();
        Self { device, beam: Sequencer::new(timing, now), memory: memory.into(),
            back: Vec::new(), mode: None, pal: Pal::new(), palette: [0; 768], format,
            collecting: false, rows: 0, split: usize::MAX, last_ns: now }
    }
    pub fn same_device(&self, device: &VgaState, memory: &SharedMemory) -> bool {
        self.memory.same_backing(memory)
            && match (&self.device, device) {
                (Device::Legacy(a), VgaState::Legacy(b)) => a.registers.same_device(&b.registers),
                (Device::Vbe(a), VgaState::Vbe(b)) => a.same_device(b),
                _ => false,
            }
    }
    /// Allocation is done by the owner before/while binding, never by advance.
    /// Rebinding an unchanged device only reserves capacity, not register state.
    pub fn reserve(&mut self, pixels: usize, front: &mut Vec<u8>) {
        let bytes = pixels * usize::from(self.format.bytes_per_pixel) + PACKED_ROW_PADDING;
        for buffer in [&mut self.back, front] {
            if buffer.capacity() < bytes {
                let length = buffer.len();
                buffer.reserve(bytes.saturating_sub(length));
                // Vec capacity is only virtual space in the demand-paged
                // kernel heap. Back ALL capacity on the owner core before
                // handing it to the allocation-free scanout consumer.
                buffer.resize(buffer.capacity(), 0);
                buffer.truncate(length);
            }
        }
    }
    fn row_step(&self) -> u16 {
        self.mode.map_or(1, |mode| (usize::from(self.beam.timing().vertical_display)
            / dimensions(mode).1.max(1)).max(1) as u16)
    }
    pub fn deadline_ns(&self) -> u64 {
        self.beam.row_deadline(PHASES, self.beam.timing().vertical_display, self.row_step())
    }

    /// Physical presentation must leave the guest-visible retrace pulse free.
    /// A completed active image can wait until that frame's retrace has ended.
    pub fn present_after_ns(&self, now: u64) -> u64 {
        let timing = self.beam.timing();
        let clock = timing.clock_at(now);
        let frame = timing.frame_clocks();
        if frame == 0 || timing.retrace_start >= timing.vertical_total { return now; }
        let end = clock / frame * frame
            + u64::from(timing.retrace_end) * u64::from(timing.horizontal_total);
        timing.time_at(end).max(now)
    }

    /// Process all phases through `now`, swapping only a completed active image
    /// into front. Registers are read at their hardware latch/fetch phases.
    pub fn advance(&mut self, now: u64, front: &mut Vec<u8>, mut checkpoint: impl FnMut()) -> Option<VgaMode> {
        let timing = self.device.timing();
        if timing != self.beam.timing() {
            self.beam.reprogram(timing, now);
            self.collecting = false;
        }
        // After suspension, historical pixels no longer exist in VRAM. Drop
        // the incomplete image and start at the next frame, rather than invent
        // many old frames from current memory or starve the guest catching up.
        let frame_ns = timing.time_at(timing.frame_clocks());
        if now.saturating_sub(self.last_ns) > frame_ns {
            self.beam = Sequencer::new(timing, now);
            self.collecting = false;
        }
        self.last_ns = now;
        let mut completed = None;
        while let Some(event) = self.beam.next_row_event(now, PHASES, timing.vertical_display, self.row_step()) {
            match event.phase {
                Phase::RetraceStart => { if let Device::Legacy(v) = &mut self.device { v.latch_display_start(event.frame + 1); } }
                Phase::RetraceEnd => { if let Device::Legacy(v) = &mut self.device { v.latch_pixel_pan(event.frame + 1); } }
                Phase::FrameStart => {
                    self.mode = self.device.mode();
                    self.rows = 0;
                    self.split = usize::MAX;
                    self.collecting = false;
                    if let Some(mode) = self.mode {
                        let (w, h) = dimensions(mode);
                        let bytes = w * h * usize::from(self.format.bytes_per_pixel) + PACKED_ROW_PADDING;
                        if w != 0 && h != 0 && bytes <= self.back.capacity() && bytes <= front.capacity() {
                            self.back.resize(bytes, 0);
                            self.collecting = true;
                        }
                    }
                }
                Phase::RowStart => {
                    checkpoint();
                    let Some(mode) = self.mode.filter(|_| self.collecting) else { continue };
                    let (w, h) = dimensions(mode);
                    let line = usize::from(event.line);
                    let repeat = (usize::from(timing.vertical_display) / h).max(1);
                    let split = match &self.device {
                        Device::Legacy(v) if v.svga.active.get() != 0 => v.line_compare(h),
                        Device::Legacy(v) => (usize::from(v.crtc.get(0x18))
                            | (usize::from(v.crtc.get(7) & 0x10) << 4)
                            | (usize::from(v.crtc.get(9) & 0x40) << 3)) + 1,
                        Device::Vbe(v) => v.line_compare(),
                    };
                    if line == split { self.split = line.div_ceil(repeat); }
                    if line >= usize::from(timing.vertical_display) || !line.is_multiple_of(repeat) { continue; }
                    let row = line / repeat;
                    if row >= h || row != self.rows { continue; }
                    let mem = self.memory.as_memory();
                    let mut frame = match &self.device {
                        Device::Legacy(v) => legacy_frame(v, mem, mode, (now / 250_000_000).is_multiple_of(2)),
                        Device::Vbe(v) => v.frame(mem),
                    };
                    frame.line_compare = self.split;
                    if matches!(frame.mode, VgaMode::LinearSvga { .. }) {
                        self.pal.sync_vbe(&frame.palette, frame.dac_mask, self.format, &mut self.palette);
                    } else {
                        self.pal.sync(&frame.palette, frame.dac_mask, self.format, &mut self.palette);
                    }
                    self.pal.sync_planar(&frame.ac);
                    let stride = w * usize::from(self.format.bytes_per_pixel);
                    render_row_packed(&frame, row, &self.pal,
                        &mut self.back[row * stride..(row + 1) * stride + PACKED_ROW_PADDING]);
                    self.rows += 1;
                    if self.rows == h {
                        core::mem::swap(front, &mut self.back);
                        completed = Some(mode);
                        self.collecting = false;
                    }
                }
                _ => {}
            }
        }
        completed
    }
}

/// Decode display registers for the supplied live plane storage.
pub fn legacy_frame<'a>(
    state: &LegacyVgaState, memory: Memory<'a>, mode: VgaMode, cursor_phase: bool,
) -> Frame<'a> {
    if matches!(mode, VgaMode::LinearSvga { .. }) {
        return Frame {
            memory: Some(memory), mode, vram: &[], planes: &[],
            plane_layout: crate::VramLayout::PlaneMinor, ac: [0; 21],
            palette: state.svga.palette.read(), dac_mask: state.dac_mask.get(),
            font: &[], font_b: &[], font_maps: None, blink: false,
            text_cursor: None, cga_palette: [0; 4],
            start_offset: state.svga.display_byte_offset(),
            pixel_pan: 0, split_pixel_pan: 0,
            line_compare: state.line_compare(usize::from(state.svga.height.get())), blank_start: usize::MAX,
        };
    }
    let (_, h) = dimensions(mode);
    let planar = matches!(mode, VgaMode::Planar16 { .. } | VgaMode::ModeX { .. });
    let mode13 = matches!(mode, VgaMode::Mode13h);
    let seq3 = state.seq.get(3);
    let map_b = (seq3 & 3) << 1 | (seq3 >> 4) & 1;
    let map_a = ((seq3 >> 2) & 3) << 1 | (seq3 >> 5) & 1;
    let pan = if matches!(mode, VgaMode::ModeX { .. } | VgaMode::Mode13h) {
        usize::from((state.pixel_pan() >> 1) & 3)
    } else if planar { usize::from(state.pixel_pan() & 7) } else { 0 };
    let start = usize::from(state.display_start());
    let ac = state.ac.read();
    Frame {
        memory: Some(memory), mode, vram: &[], planes: &[], plane_layout: state.layout(),
        ac, palette: state.dac.read(), dac_mask: state.dac_mask.get(),
        font: &[], font_b: &[], font_maps: Some((map_a, map_b)), blink: ac[16] & 8 != 0,
        text_cursor: crate::TextCursor::from_crtc(&state.crtc.read(), cursor_phase),
        cga_palette: match mode {
            VgaMode::Cga4 => crate::cga4_palette(state.cga_mode_ctl.get(), state.cga_color_select.get()),
            VgaMode::Cga2 => [0, crate::CGA16[usize::from(state.cga_color_select.get() & 15)], 0, 0],
            _ => [0; 4],
        },
        start_offset: if planar || matches!(mode, VgaMode::Text { .. }) { start } else if mode13 { start * 4 } else { 0 },
        pixel_pan: pan, split_pixel_pan: if ac[16] & 0x20 != 0 { 0 } else { pan },
        line_compare: if planar || mode13 { state.line_compare(h) } else { usize::MAX },
        blank_start: if (state.seq.get(1) & 0x20 != 0) || (state.ac_index.get() & 0x20 == 0) {
            0
        } else if planar || mode13 {
            state.vertical_blank_start(h)
        } else {
            usize::MAX
        },
    }
}
