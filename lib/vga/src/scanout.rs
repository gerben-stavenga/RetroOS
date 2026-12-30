//! One scanout consumer, driven synchronously on CPU entry or asynchronously
//! by a media core. Only the consumer owns latches and the partial image.
use alloc::vec::Vec;
use crate::{beam::{Phase, Sequencer}, memory::{Memory, SharedMemory}, Frame, VgaState,
    Pal, PixelFormat, VgaMode, dimensions, render_row_packed, PACKED_ROW_PADDING};

// Scanout observes address/panning latches and row fetches. Horizontal blank
// edges do not change its state and must not cause extra CPU wakeups.
const PHASES: &[Phase] = &[Phase::RetraceStart, Phase::RetraceEnd, Phase::FrameStart, Phase::RowStart];

pub struct Scanout {
    device: VgaState,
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
    pub fn new(device: &VgaState, memory: impl Into<SharedMemory>, format: PixelFormat, now: u64) -> Self {
        let device = device.scanout_view();
        let timing = device.timing();
        Self { device, beam: Sequencer::new(timing, now), memory: memory.into(),
            back: Vec::new(), mode: None, pal: Pal::new(), palette: [0; 768], format,
            collecting: false, rows: 0, split: usize::MAX, last_ns: now }
    }
    pub fn same_device(&self, device: &VgaState, memory: &SharedMemory) -> bool {
        self.memory.same_backing(memory)
            && self.device.registers.same_device(&device.registers)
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
        self.advance_inner(now, front, false, &mut checkpoint)
    }

    /// Single-threaded variant for Ring-3 `DOS.DLL`: registers cannot mutate
    /// while this call runs, so `legacy_frame` and palette sync are hoisted out
    /// of the per-row loop (cutting per-frame overhead by ~10x).
    pub fn advance_sync(&mut self, now: u64, front: &mut Vec<u8>) -> Option<VgaMode> {
        self.advance_inner(now, front, true, &mut || {})
    }

    fn advance_inner(&mut self, now: u64, front: &mut Vec<u8>, single_threaded: bool, checkpoint: &mut impl FnMut()) -> Option<VgaMode> {
        let timing = self.device.timing();
        if timing != self.beam.timing() {
            self.beam.reprogram(timing, now);
            self.collecting = false;
        }
        // After suspension, historical pixels no longer exist in VRAM. Drop
        // the incomplete image and start at the next frame, rather than invent
        // many old frames from current memory or starve the guest catching up.
        let frame_ns = timing.time_at(timing.frame_clocks());
        if now.saturating_sub(self.last_ns) > frame_ns.saturating_mul(2) {
            self.beam = Sequencer::new(timing, now);
            self.collecting = false;
        }
        self.last_ns = now;
        let mut completed = None;
        let mut cached_frame: Option<(VgaMode, Frame<'_>)> = None;
        while let Some(event) = self.beam.next_row_event(now, PHASES, timing.vertical_display, self.row_step()) {
            match event.phase {
                Phase::RetraceStart => {
                    self.device.latch_display_start(event.frame + 1);
                    cached_frame = None;
                }
                Phase::RetraceEnd => {
                    self.device.latch_pixel_pan(event.frame + 1);
                    cached_frame = None;
                }
                Phase::FrameStart => {
                    self.mode = self.device.classify_mode();
                    self.rows = 0;
                    self.split = usize::MAX;
                    self.collecting = false;
                    cached_frame = None;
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
                    let v = &self.device;
                    let split = if v.vbe_mode().is_some() {
                        v.line_compare(h).saturating_mul(repeat)
                    } else {
                        (usize::from(v.crtc.get(0x18))
                            | (usize::from(v.crtc.get(7) & 0x10) << 4)
                            | (usize::from(v.crtc.get(9) & 0x40) << 3)) + 1
                    };
                    if self.split == usize::MAX && line >= split {
                        self.split = split.div_ceil(repeat);
                    }
                    if line >= usize::from(timing.vertical_display) || !line.is_multiple_of(repeat) { continue; }
                    let row = line / repeat;
                    if row >= h || row != self.rows { continue; }
                    let stride = w * usize::from(self.format.bytes_per_pixel);
                    let row_start = row * stride;
                    let row_end = (row + 1) * stride;
                    if single_threaded {
                        let frame = match cached_frame.as_mut() {
                            Some((m, f)) if *m == mode => {
                                f.line_compare = self.split;
                                f
                            }
                            _ => {
                                let mem = self.memory.as_memory();
                                let mut f = legacy_frame(&self.device, mem, mode, (now / 250_000_000).is_multiple_of(2));
                                f.line_compare = self.split;
                                if matches!(f.mode, VgaMode::LinearSvga { .. }) {
                                    self.pal.sync_vbe(&f.palette, f.dac_mask, self.format, &mut self.palette);
                                } else {
                                    self.pal.sync(&f.palette, f.dac_mask, self.format, &mut self.palette);
                                }
                                self.pal.sync_planar(&f.ac);
                                cached_frame = Some((mode, f));
                                &mut cached_frame.as_mut().unwrap().1
                            }
                        };
                        render_row_packed(frame, row, &self.pal,
                            &mut self.back[row_start..row_end + PACKED_ROW_PADDING]);
                    } else {
                        let seq0 = self.device.vram_seq.get();
                        core::sync::atomic::fence(core::sync::atomic::Ordering::Acquire);
                        let mut clean = (seq0 & 1) == 0;
                        if clean {
                            let mem = self.memory.as_memory();
                            let mut frame = legacy_frame(&self.device, mem, mode, (now / 250_000_000).is_multiple_of(2));
                            frame.line_compare = self.split;
                            if matches!(frame.mode, VgaMode::LinearSvga { .. }) {
                                self.pal.sync_vbe(&frame.palette, frame.dac_mask, self.format, &mut self.palette);
                            } else {
                                self.pal.sync(&frame.palette, frame.dac_mask, self.format, &mut self.palette);
                            }
                            self.pal.sync_planar(&frame.ac);
                            render_row_packed(&frame, row, &self.pal,
                                &mut self.back[row_start..row_end + PACKED_ROW_PADDING]);
                            core::sync::atomic::fence(core::sync::atomic::Ordering::Acquire);
                            clean = self.device.vram_seq.get() == seq0;
                        }
                        if !clean && front.len() >= row_end {
                            self.back[row_start..row_end].copy_from_slice(&front[row_start..row_end]);
                        }
                    }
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
    state: &VgaState, memory: Memory<'a>, mode: VgaMode, cursor_phase: bool,
) -> Frame<'a> {
    if let Some(vbe) = state.vbe_mode() {
        return Frame {
            memory: Some(memory), mode, vram: &[], planes: &[],
            plane_layout: crate::VramLayout::PlaneMinor, ac: [0; 21],
            palette: state.dac_rgb8(), dac_mask: state.dac_mask.get(),
            font: &[], font_b: &[], font_maps: None, blink: false,
            text_cursor: None, cga_palette: [0; 4],
            start_offset: state.svga.display_byte_offset(&vbe),
            pixel_pan: 0, split_pixel_pan: 0,
            line_compare: state.line_compare(usize::from(vbe.height)), blank_start: usize::MAX,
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
