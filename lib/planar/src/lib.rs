//! Allocation-free planar VGA device, shared by the kernel and supervisor.
#![no_std]
#[cfg(test)] extern crate alloc;
pub mod beam;
pub mod modes;
pub use modes::*;
pub mod instruction;
use core::sync::atomic::{AtomicU8, AtomicU16, AtomicU32, Ordering};
#[repr(transparent)]
#[derive(Debug)]
pub struct Word(AtomicU16);
impl Word {
    pub fn new(value: u16) -> Self { Self(AtomicU16::new(value)) }
    pub fn get(&self) -> u16 { self.0.load(Ordering::Relaxed) }
    pub fn set(&self, value: u16) { self.0.store(value, Ordering::Relaxed); }
}
#[repr(transparent)]
#[derive(Debug)]
pub struct Dword(AtomicU32);
impl Dword {
    pub const fn new(value: u32) -> Self { Self(AtomicU32::new(value)) }
    pub fn get(&self) -> u32 { self.0.load(Ordering::Relaxed) }
    pub fn set(&self, value: u32) { self.0.store(value, Ordering::Relaxed); }
}

#[repr(transparent)]
#[derive(Debug)]
pub struct Byte(AtomicU8);
impl Byte {
    pub fn new(value: u8) -> Self { Self(AtomicU8::new(value)) }
    #[inline] pub fn get(&self) -> u8 { self.0.load(Ordering::Relaxed) }
    #[inline] pub fn set(&self, value: u8) { self.0.store(value, Ordering::Relaxed); }
}
#[repr(transparent)]
#[derive(Debug)]
pub struct Bytes<const N: usize>([AtomicU8; N]);
impl<const N: usize> Bytes<N> {
    pub fn new(values: [u8; N]) -> Self { Self(values.map(AtomicU8::new)) }
    #[inline] pub fn get(&self, index: usize) -> u8 { self.0[index].load(Ordering::Relaxed) }
    #[inline] pub fn set(&self, index: usize, value: u8) { self.0[index].store(value, Ordering::Relaxed); }
    pub fn read(&self) -> [u8; N] { core::array::from_fn(|i| self.get(i)) }
    pub fn write(&self, values: [u8; N]) { self.write_range(0, &values); }
    pub fn write_range(&self, start: usize, values: &[u8]) {
        assert!(start <= N && values.len() <= N - start);
        for (i, value) in values.iter().enumerate() { self.set(start + i, *value); }
    }
}

/// The mode a VBE set-mode call selected. Fixed until the next mode set;
/// everything a program may change afterwards (pitch, bank, display start,
/// DAC width) is a register in [`SvgaRegs`] or the VGA DAC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VbeMode {
    pub number: u16,
    pub width: u16,
    pub height: u16,
    pub bpp: u8,
    pub linear: bool,
    pub framebuffer_bytes: u32,
}

impl VbeMode {
    /// The value VBE 4F03h reports: the mode number plus the LFB bit.
    pub fn value(&self) -> u16 { self.number | if self.linear { 0x4000 } else { 0 } }

    pub fn bytes_per_pixel(&self) -> u16 { u16::from(self.bpp.div_ceil(8)).max(1) }

    /// VBE 4F06h set: the requested logical scanline in bytes, if it holds at
    /// least one visible row.
    pub fn scan_line_pitch(&self, value: u16, in_bytes: bool) -> Option<u16> {
        let pitch = if in_bytes { value } else { value.checked_mul(self.bytes_per_pixel())? };
        (pitch >= self.width.saturating_mul(self.bytes_per_pixel())).then_some(pitch)
    }

    /// VBE 4F06h result for a logical scanline of `pitch` bytes.
    pub fn scan_line(&self, pitch: u16) -> ScanLine {
        ScanLine {
            bytes: pitch,
            pixels: pitch / self.bytes_per_pixel(),
            lines: (self.framebuffer_bytes / u32::from(pitch.max(1))).min(u32::from(u16::MAX)) as u16,
        }
    }

    /// Byte offset of display start (x, y), if the whole viewport then fits
    /// in the framebuffer. Wide arithmetic: x/y are guest-controlled.
    pub fn start_offset(&self, pitch: u16, x: u16, y: u16) -> Option<u32> {
        let pitch = u64::from(pitch);
        let step = u64::from(self.bytes_per_pixel());
        let start = u64::from(y) * pitch + u64::from(x) * step;
        let visible = u64::from(self.height.saturating_sub(1)) * pitch + u64::from(self.width) * step;
        (start + visible <= u64::from(self.framebuffer_bytes)).then_some(start as u32)
    }

    pub fn timing(&self) -> beam::Timing {
        let w = self.width.max(1);
        let h = self.height.max(1);
        let horizontal = w + 80;
        let vertical = h + 20;
        beam::Timing {
            dot_hz: u32::from(horizontal) * u32::from(vertical) * 70,
            dots_per_clock: 1,
            horizontal_total: horizontal,
            horizontal_display: w,
            horizontal_blank_start: w,
            horizontal_blank_end: horizontal,
            vertical_total: vertical,
            vertical_display: h,
            blank_start: h,
            blank_end: vertical,
            retrace_start: h + 1,
            retrace_end: h + 4,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScanLine {
    pub bytes: u16,
    pub pixels: u16,
    pub lines: u16,
}

/// What the card scans out. VBE is not a second device: it is the VGA with
/// its extended registers selecting a packed framebuffer mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Display {
    Vga,
    SvgaVbe { mode: VbeMode },
}

/// A whole number of 4-byte VBE palette entries inside the 256-entry DAC.
pub fn vbe_palette_range(start: u16, bytes: usize) -> bool {
    bytes.is_multiple_of(4) && start < 256 && bytes / 4 <= 256 - usize::from(start)
}

/// SVGA extended registers. The selected mode is encoded here (mode number 0
/// means plain VGA) and read back only through [`Registers::display`].
#[repr(C)]
pub struct SvgaRegs {
    mode_number: Word,
    width: Word,
    height: Word,
    bpp: Byte,
    linear: Byte,
    framebuffer_bytes: Dword,
    pub logical_pitch: Word,
    pub bank: Word,
    pub display_start_x: Word,
    pub display_start_y: Word,
}

impl SvgaRegs {
    /// A fresh register block, or a copy of `source`.
    pub fn new(source: Option<&Self>) -> Self {
        let w = |f: fn(&Self) -> &Word| Word::new(source.map_or(0, |s| f(s).get()));
        let b = |f: fn(&Self) -> &Byte| Byte::new(source.map_or(0, |s| f(s).get()));
        Self {
            mode_number: w(|s| &s.mode_number),
            width: w(|s| &s.width),
            height: w(|s| &s.height),
            bpp: b(|s| &s.bpp),
            linear: b(|s| &s.linear),
            framebuffer_bytes: Dword::new(source.map_or(0, |s| s.framebuffer_bytes.get())),
            logical_pitch: w(|s| &s.logical_pitch),
            bank: w(|s| &s.bank),
            display_start_x: w(|s| &s.display_start_x),
            display_start_y: w(|s| &s.display_start_y),
        }
    }

    fn copy_from(&self, source: &Self) {
        for (dst, src) in [
            (&self.mode_number, &source.mode_number), (&self.width, &source.width),
            (&self.height, &source.height), (&self.logical_pitch, &source.logical_pitch),
            (&self.bank, &source.bank), (&self.display_start_x, &source.display_start_x),
            (&self.display_start_y, &source.display_start_y),
        ] {
            dst.set(src.get());
        }
        self.bpp.set(source.bpp.get());
        self.linear.set(source.linear.get());
        self.framebuffer_bytes.set(source.framebuffer_bytes.get());
    }

    /// Byte offset of the displayed pixel (0,0) in the framebuffer.
    #[inline]
    pub fn display_byte_offset(&self, mode: &VbeMode) -> usize {
        usize::from(self.display_start_y.get()) * usize::from(self.logical_pitch.get())
            + usize::from(self.display_start_x.get()) * usize::from(mode.bytes_per_pixel())
    }

    #[inline]
    pub fn visible_frame_bytes(&self, mode: &VbeMode) -> usize {
        usize::from(self.logical_pitch.get()) * usize::from(mode.height)
    }
}

#[repr(C, align(4096))]
pub struct Registers {
    /// Legacy VGA decoding is disabled while the device presents VBE memory.
    pub enabled: Byte,
    pub profile_enabled: Byte,
    pub profile: Profile,
    pub seq_index: Byte,
    pub gc_index: Byte,
    pub crtc_index: Byte,
    pub ac_index: Byte,
    pub ac_pending_data: Byte,
    pub dac_index: Byte,
    pub dac_state: Byte,
    pub dac_read_index: Byte,
    pub dac_rsub: Byte,
    pub dac_wsub: Byte,
    pub latches: Bytes<4>,
    pub latches_valid: Byte,
    pub misc_output: Byte,
    pub feature_ctl: Byte,
    pub cga_mode_ctl: Byte,
    pub cga_color_select: Byte,
    pub seq: Bytes<5>,
    pub crtc: Bytes<25>,
    pub gc: Bytes<9>,
    pub ac: Bytes<21>,
    pub dac: Bytes<768>,
    pub dac_mask: Byte,
    /// DAC component width: 6 after reset, 8 after VBE 4F08h. Entries in
    /// `dac` are stored at the width they were written with.
    pub dac_bits: Byte,
    #[doc(hidden)]
    pub trap_mode_bits: Dword,
    /// Seqlock incremented (odd = in progress, even = stable) around VGA VRAM
    /// layout transitions (`PlaneMinor` <-> `OddEven`) so concurrent scanout
    /// never reads half-permuted plane memory.
    pub vram_seq: Dword,
    pub svga: SvgaRegs,
}
const _: () = assert!(core::mem::size_of::<Registers>() == 4096);
#[inline]
fn vga_alu(func: u8, val: u8, latch: u8) -> u8 {
    match func & 3 {
        0 => val,
        1 => val & latch,
        2 => val | latch,
        _ => val ^ latch,
    }
}

/// Apply one CPU store of `cpu` at a plane offset whose current plane bytes are
/// `cur` and whose VGA latches (loaded by the most recent read) are `latches`.
/// Returns the new 4 plane bytes. Planes not selected by the map mask are
/// returned unchanged. Implements write modes 0/1/2/3 incl. set/reset, ALU
/// function, and the bit mask. Write mode 1 is the latched copy (the `cpu`
/// value is ignored — the latches are written straight through), which is how
/// Mode X plane-parallel blits move 4 pixels per store.
pub fn planar_write(cur: [u8; 4], latches: [u8; 4], gc: &[u8; 9], map_mask: u8, cpu: u8) -> [u8; 4] {
    let write_mode = gc[5] & 3;
    let rotate = (gc[3] & 7) as u32;
    let func = (gc[3] >> 3) & 3;
    let bit_mask = gc[8];
    let esr = gc[1] & 0x0F;
    let sr = gc[0] & 0x0F;
    let rotated = cpu.rotate_right(rotate);

    let mut out = cur;
    for p in 0..4 {
        if map_mask & (1 << p) == 0 {
            continue;
        }
        let latch = latches[p];
        out[p] = match write_mode {
            // Write mode 0: per-plane set/reset or rotated CPU data, through the
            // ALU against the latch, then merged with the latch by the bit mask.
            0 => {
                let val = if esr & (1 << p) != 0 {
                    if sr & (1 << p) != 0 { 0xFF } else { 0x00 }
                } else {
                    rotated
                };
                let v = vga_alu(func, val, latch);
                (v & bit_mask) | (latch & !bit_mask)
            }
            // Write mode 1: latched copy — write the latch directly (CPU ignored).
            1 => latch,
            // Write mode 2: each CPU bit selects the whole plane (0x00/0xFF),
            // through the ALU and bit mask. Used for fast solid-colour fills.
            2 => {
                let val = if cpu & (1 << p) != 0 { 0xFF } else { 0x00 };
                let v = vga_alu(func, val, latch);
                (v & bit_mask) | (latch & !bit_mask)
            }
            // Write mode 3: rotated CPU data AND bit-mask forms the effective
            // mask; the colour comes from set/reset (always, no enable gate).
            _ => {
                let eff_mask = rotated & bit_mask;
                let val = if sr & (1 << p) != 0 { 0xFF } else { 0x00 };
                let v = vga_alu(func, val, latch);
                (v & eff_mask) | (latch & !eff_mask)
            }
        };
    }
    out
}

/// Read one offset: always loads all 4 plane bytes into the latches (returned
/// as the second tuple element) and returns the byte the CPU sees. Read mode 0
/// returns the plane chosen by Read Map Select; read mode 1 returns the
/// color-compare result (1 bits where all don't-care planes match Color Compare).
pub fn planar_read(cur: [u8; 4], gc: &[u8; 9]) -> (u8, [u8; 4]) {
    let data = if (gc[5] >> 3) & 1 == 0 {
        cur[(gc[4] & 3) as usize]
    } else {
        let cc = gc[2] & 0x0F;
        let dc = gc[7] & 0x0F;
        let mut r = 0xFFu8;
        for (p, &plane) in cur.iter().enumerate() {
            if dc & (1 << p) != 0 {
                r &= if cc & (1 << p) != 0 { plane } else { !plane };
            }
        }
        r
    };
    (data, cur)
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VramLayout {
    /// Four adjacent bytes are the four maps at one offset:
    /// `index = 4 * offset + plane`. Chain-4's standard 64K window is the
    /// first 64K of this ordering.
    PlaneMinor,
    /// Two complete 128K plane sets. Set 0 interleaves maps 0/1 and set 1
    /// interleaves maps 2/3:
    /// `index = (plane >> 1) * 128K + 2 * offset + (plane & 1)`.
    OddEven,
}

impl VramLayout {
    #[inline]
    pub const fn index(self, plane: usize, offset: usize) -> usize {
        match self {
            Self::PlaneMinor => 4 * offset + plane,
            Self::OddEven => (plane >> 1) * 0x20000 + 2 * offset + (plane & 1),
        }
    }

    /// Fast linear-pass permutation of the 256 KiB VGA plane store using a
    /// caller-supplied 256 KiB scratch buffer (50x faster than in-place cycle
    /// walking for apps like Impulse Tracker that toggle Plane 2 font access
    /// on every mouse movement).
    pub fn transition_memory_with_scratch(mem: Memory<'_>, scratch: &mut [u8], from: Self, to: Self) {
        if from == to {
            return;
        }
        assert!(mem.len() >= 4 * 65536 && scratch.len() >= 4 * 65536);
        let src = mem.bytes();
        match to {
            Self::OddEven => {
                for off in 0..65536usize {
                    let s = off * 4;
                    let d = off * 2;
                    scratch[d] = src[s].load(Ordering::Relaxed);
                    scratch[d + 1] = src[s + 1].load(Ordering::Relaxed);
                    scratch[0x20000 + d] = src[s + 2].load(Ordering::Relaxed);
                    scratch[0x20000 + d + 1] = src[s + 3].load(Ordering::Relaxed);
                }
            }
            Self::PlaneMinor => {
                for off in 0..65536usize {
                    let s = off * 2;
                    let d = off * 4;
                    scratch[d] = src[s].load(Ordering::Relaxed);
                    scratch[d + 1] = src[s + 1].load(Ordering::Relaxed);
                    scratch[d + 2] = src[0x20000 + s].load(Ordering::Relaxed);
                    scratch[d + 3] = src[0x20000 + s + 1].load(Ordering::Relaxed);
                }
            }
        }
        for (dst, &val) in src[..4 * 65536].iter().zip(&scratch[..4 * 65536]) {
            dst.store(val, Ordering::Relaxed);
        }
    }

    /// In-place permutation of the 256 KiB VGA plane store between `PlaneMinor`
    /// and `OddEven`. Each 2-byte pair `(plane 0,1)` or `(plane 2,3)` moves via
    /// a 17-bit bit rotation (`2^17 - 1 = 131071` is prime, so every non-fixed
    /// index lies in a cycle of length 17). Zero heap or stack allocation.
    pub fn transition_memory(mem: Memory<'_>, from: Self, to: Self) {
        if from == to {
            return;
        }
        assert!(mem.len() >= 4 * 65536);
        let to_odd_even = matches!(to, Self::OddEven);
        for start in 1..0x1FFFFusize {
            let mut x = ((start & 0xFFFF) << 1) | (start >> 16);
            let mut is_min = true;
            for _ in 0..16 {
                if x < start {
                    is_min = false;
                    break;
                }
                x = ((x & 0xFFFF) << 1) | (x >> 16);
            }
            if !is_min {
                continue;
            }
            let mut cur = start;
            let mut v0 = mem.get(2 * cur).unwrap();
            let mut v1 = mem.get(2 * cur + 1).unwrap();
            for _ in 0..17 {
                let nxt = if to_odd_even {
                    (cur >> 1) | ((cur & 1) << 16)
                } else {
                    ((cur & 0xFFFF) << 1) | (cur >> 16)
                };
                let t0 = mem.get(2 * nxt).unwrap();
                let t1 = mem.get(2 * nxt + 1).unwrap();
                mem.put(2 * nxt, v0);
                mem.put(2 * nxt + 1, v1);
                v0 = t0;
                v1 = t1;
                cur = nxt;
            }
        }
    }

    /// In-place permutation of a 256 KiB byte slice between `PlaneMinor` and `OddEven`.
    pub fn transition_slice(vram: &mut [u8], from: Self, to: Self) {
        if from == to {
            return;
        }
        assert!(vram.len() >= 4 * 65536);
        let to_odd_even = matches!(to, Self::OddEven);
        for start in 1..0x1FFFFusize {
            let mut x = ((start & 0xFFFF) << 1) | (start >> 16);
            let mut is_min = true;
            for _ in 0..16 {
                if x < start {
                    is_min = false;
                    break;
                }
                x = ((x & 0xFFFF) << 1) | (x >> 16);
            }
            if !is_min {
                continue;
            }
            let mut cur = start;
            let mut v0 = vram[2 * cur];
            let mut v1 = vram[2 * cur + 1];
            for _ in 0..17 {
                let nxt = if to_odd_even {
                    (cur >> 1) | ((cur & 1) << 16)
                } else {
                    ((cur & 0xFFFF) << 1) | (cur >> 16)
                };
                let t0 = vram[2 * nxt];
                let t1 = vram[2 * nxt + 1];
                vram[2 * nxt] = v0;
                vram[2 * nxt + 1] = v1;
                v0 = t0;
                v1 = t1;
                cur = nxt;
            }
        }
    }
}

#[derive(Clone, Copy)]
pub struct Memory<'a> { bytes: &'a [AtomicU8] }
impl<'a> Memory<'a> {
    /// # Safety
    /// The range remains mapped for 'a. Concurrent kernel accesses must be
    /// atomic byte accesses; no mutable Rust slice may alias this storage.
    pub unsafe fn mapped(base: *mut u8, len: usize) -> Self {
        Self { bytes: unsafe { core::slice::from_raw_parts(base.cast(), len) } }
    }
    pub fn from_bytes(bytes: &'a [AtomicU8]) -> Self { Self { bytes } }
    pub fn len(self) -> usize { self.bytes.len() }
    pub fn is_empty(self) -> bool { self.bytes.is_empty() }
    pub fn load_font(self, layout: VramLayout, map: usize, first: usize, font: &[u8], glyph_h: usize) {
        assert!(map < 8 && (1..=32).contains(&glyph_h));
        assert!(self.len() >= 4 * 65536);
        assert!(font.len().is_multiple_of(glyph_h) && first + font.len() / glyph_h <= 256);
        for i in 0..font.len() / glyph_h {
            for row in 0..32 {
                let value = if row < glyph_h { font[i * glyph_h + row] } else { 0 };
                self.put(layout.index(2, map * 0x2000 + (first + i) * 32 + row), value);
            }
        }
    }
    #[inline] pub fn get(self, index: usize) -> Option<u8> {
        self.bytes.get(index).map(|v| v.load(Ordering::Relaxed))
    }
    #[inline] pub fn put(self, index: usize, value: u8) {
        self.bytes[index].store(value, Ordering::Relaxed);
    }
    pub fn range(self, start: usize, len: usize) -> Self {
        Self { bytes: &self.bytes[start..start + len] }
    }
    pub fn copy_from(self, source: &[u8]) {
        assert_eq!(source.len(), self.len());
        for (i, value) in source.iter().enumerate() { self.put(i, *value); }
    }
    pub fn bytes(self) -> &'a [AtomicU8] { self.bytes }
    pub fn copy_to(self, destination: &mut [u8]) {
        assert_eq!(destination.len(), self.len());
        for (byte, cell) in destination.iter_mut().zip(self.bytes) {
            *byte = cell.load(Ordering::Relaxed);
        }
    }
    pub fn fill(self, value: u8) {
        for byte in self.bytes { byte.store(value, Ordering::Relaxed); }
    }
}

impl Registers {
    /// Copy all scanout-visible legacy VGA registers from `src` into `self`.
    /// Used by the Ring-3 shadow scanout consumer to initialize or resync after
    /// a full mode set.
    pub fn copy_scanout_from(&self, src: &Registers) {
        self.enabled.set(src.enabled.get());
        self.misc_output.set(src.misc_output.get());
        self.cga_mode_ctl.set(src.cga_mode_ctl.get());
        self.cga_color_select.set(src.cga_color_select.get());
        self.ac_index.set(src.ac_index.get());
        self.dac_mask.set(src.dac_mask.get());
        self.dac_bits.set(src.dac_bits.get());
        self.trap_mode_bits.set(src.trap_mode_bits.get());
        self.seq.write(src.seq.read());
        self.crtc.write(src.crtc.read());
        self.gc.write(src.gc.read());
        self.ac.write(src.ac.read());
        self.dac.write(src.dac.read());
    }

    pub fn display(&self) -> Display {
        let svga = &self.svga;
        match svga.mode_number.get() {
            0 => Display::Vga,
            number => Display::SvgaVbe { mode: VbeMode {
                number,
                width: svga.width.get(),
                height: svga.height.get(),
                bpp: svga.bpp.get(),
                linear: svga.linear.get() != 0,
                framebuffer_bytes: svga.framebuffer_bytes.get(),
            } },
        }
    }

    pub fn vbe_mode(&self) -> Option<VbeMode> {
        match self.display() {
            Display::SvgaVbe { mode } => Some(mode),
            Display::Vga => None,
        }
    }

    /// VBE 4F05h: the current bank, after switching to `set`. `None` unless
    /// a banked VBE mode is displayed.
    pub fn vbe_window(&self, set: Option<u16>) -> Option<u16> {
        self.vbe_mode().filter(|mode| !mode.linear)?;
        if let Some(bank) = set { self.svga.bank.set(bank); }
        Some(self.svga.bank.get())
    }

    /// VBE 4F07h set. Rejected unless the whole viewport fits.
    pub fn vbe_set_display_start(&self, x: u16, y: u16) -> bool {
        let Some(mode) = self.vbe_mode() else { return false };
        if mode.start_offset(self.svga.logical_pitch.get(), x, y).is_none() { return false; }
        self.svga.display_start_x.set(x);
        self.svga.display_start_y.set(y);
        true
    }

    pub fn vbe_display_start(&self) -> (u16, u16) {
        (self.svga.display_start_x.get(), self.svga.display_start_y.get())
    }

    /// VBE 4F06h: set (`Some((value, in_bytes))`) or query the logical scanline.
    pub fn vbe_scan_line(&self, set: Option<(u16, bool)>) -> Option<ScanLine> {
        let mode = self.vbe_mode()?;
        if let Some((value, in_bytes)) = set {
            self.svga.logical_pitch.set(mode.scan_line_pitch(value, in_bytes)?);
        }
        Some(mode.scan_line(self.svga.logical_pitch.get()))
    }

    /// VBE 4F09h set: `entries` are (B, G, R, pad) at the DAC's current width.
    pub fn vbe_palette_write(&self, start: u16, entries: &[u8]) -> bool {
        if !vbe_palette_range(start, entries.len()) { return false; }
        for (i, e) in entries.chunks_exact(4).enumerate() {
            self.set_dac_entry((usize::from(start) + i) as u8, [e[2], e[1], e[0]]);
        }
        true
    }

    /// VBE 4F09h get, in the same (B, G, R, 0) format.
    pub fn vbe_palette_read(&self, start: u16, entries: &mut [u8]) -> bool {
        if !vbe_palette_range(start, entries.len()) { return false; }
        for (i, e) in entries.chunks_exact_mut(4).enumerate() {
            let [r, g, b] = self.dac_entry((usize::from(start) + i) as u8);
            e.copy_from_slice(&[b, g, r, 0]);
        }
        true
    }

    /// Select what the card scans out. A VBE mode starts with a packed pitch,
    /// bank 0, display start (0,0), the VBE CRTC defaults and a 6-bit DAC.
    /// Legacy decoding is on exactly when the display is VGA.
    pub fn set_display(&self, display: Display) {
        let svga = &self.svga;
        self.dac_bits.set(6);
        svga.bank.set(0);
        svga.display_start_x.set(0);
        svga.display_start_y.set(0);
        match display {
            Display::Vga => {
                svga.mode_number.set(0);
                self.enabled.set(1);
            }
            Display::SvgaVbe { mode } => {
                assert!(mode.number != 0);
                svga.width.set(mode.width);
                svga.height.set(mode.height);
                svga.bpp.set(mode.bpp);
                svga.linear.set(u8::from(mode.linear));
                svga.framebuffer_bytes.set(mode.framebuffer_bytes);
                svga.logical_pitch.set(mode.width.saturating_mul(mode.bytes_per_pixel()));
                svga.mode_number.set(mode.number);
                let mut crtc = [0u8; 25];
                crtc[7] = 0x10;
                crtc[9] = 0x40 | u8::from(mode.width <= 360 && mode.height <= 240);
                crtc[0x18] = 0xFF; // Line Compare off (1023 scanlines)
                self.crtc.write(crtc);
                self.crtc_index.set(0);
                self.enabled.set(0);
            }
        }
    }

    /// The DAC as 8-bit components, whatever width it is programmed at.
    pub fn dac_rgb8(&self) -> [u8; 768] {
        let mut rgb = self.dac.read();
        if self.dac_bits.get() != 8 {
            for c in &mut rgb {
                let v = *c & 0x3F;
                *c = (v << 2) | (v >> 4);
            }
        }
        rgb
    }

    fn dac_component(&self, v: u8) -> u8 {
        if self.dac_bits.get() == 8 { v } else { v & 0x3F }
    }

    /// VBE 4F08h: switch the DAC between 6- and 8-bit components. Stored
    /// entries are converted, so the visible colours do not change.
    pub fn set_dac_width(&self, bits: u8) -> bool {
        if !matches!(bits, 6 | 8) { return false; }
        let old = self.dac_bits.get();
        if old != bits {
            for i in 0..768 {
                let v = self.dac.get(i);
                self.dac.set(i, if bits == 8 { let c = v & 0x3F; (c << 2) | (c >> 4) } else { v >> 2 });
            }
            self.dac_bits.set(bits);
        }
        true
    }

    /// Program one DAC entry at the DAC's current width (VBE 4F09h).
    pub fn set_dac_entry(&self, index: u8, rgb: [u8; 3]) {
        for (i, c) in rgb.into_iter().enumerate() {
            self.dac.set(usize::from(index) * 3 + i, self.dac_component(c));
        }
    }

    pub fn dac_entry(&self, index: u8) -> [u8; 3] {
        core::array::from_fn(|i| self.dac.get(usize::from(index) * 3 + i))
    }

    /// Authoritative beam timing for this register file, shared by Ring-3
    /// `0x3DA` polling, Ring-0 `VgaState::beam`, and `Scanout`.
    pub fn timing(&self) -> beam::Timing {
        match self.display() {
            Display::SvgaVbe { mode } => mode.timing(),
            Display::Vga => beam::Timing::from_registers(
                self.misc_output.get(),
                &self.seq.read(),
                &self.crtc.read(),
            ),
        }
    }

    /// Read port `0x3DA` (Input Status #1): resets the AC flip-flop in legacy
    /// mode and returns the beam status, or `None` if neither legacy VGA nor
    /// Ring-3 SVGA is active.
    pub fn read_input_status_1(&self, now_ns: u64) -> Option<u8> {
        let legacy_on = self.enabled.get() != 0;
        if !legacy_on && self.display() == Display::Vga {
            return None;
        }
        if legacy_on {
            self.ac_pending_data.set(0);
        }
        Some(self.timing().status(now_ns))
    }

    /// Complete physical ordering implied by the sequencer memory-mode
    /// register. Chain-4 and sequential access use plane-minor storage;
    /// odd/even access interleaves the selected plane pair into its 128K set.
    pub fn layout(&self) -> VramLayout {
        if self.seq.get(4) & 0x08 != 0 || self.seq.get(4) & 0x04 != 0 {
            VramLayout::PlaneMinor
        } else {
            VramLayout::OddEven
        }
    }

    /// Shared CPU address translation for reads and writes. Plane selection
    /// is separate: it must never change the byte offset within a plane.
    /// Chain-4 consumes A1:A0 to select the plane. Otherwise,
    /// GC6 controls address pairing independently of the read/write plane
    /// selectors. Normalize paired word-mode addresses to our compact text
    /// backing on both paths, even when only one side selects odd/even planes.
    /// Byte-mode scanout (Jazz's scrolling playfield) uses the full offset.
    fn cpu_offset(&self, address: usize) -> usize {
        if self.seq.get(4) & 0x08 != 0 {
            return (address >> 2) & 0xFFFF;
        }
        let paired = self.gc.get(6) & 0x02 != 0;
        let address = if paired { address & !1 } else { address };
        let address = if paired && self.crtc.get(0x17) & 0x40 == 0 { address >> 1 } else { address };
        address & 0xFFFF
    }

    /// Resolve one CPU read in the decoded VGA aperture to the logical plane
    /// byte selected by the sequencer/graphics-controller addressing mode.
    /// The returned offset is always an offset *within a plane*; callers then
    /// use `layout()` to locate that byte in the physical backing.
    pub fn cpu_read_address(&self, address: usize) -> (usize, usize) {
        let offset = self.cpu_offset(address);
        if self.seq.get(4) & 0x08 != 0 {
            return (offset, address & 3);
        }
        if self.gc.get(5) & 0x10 != 0 {
            return (offset, usize::from(self.gc.get(4) & 2) | (address & 1));
        }
        (offset, usize::from(self.gc.get(4) & 3))
    }

    /// Resolve one CPU write to its logical per-plane offset and effective map
    /// mask. Chain-4 selects one map with A1:A0; odd/even selects one map from
    /// each pair with A0; sequential addressing leaves the sequencer map mask
    /// untouched.
    pub fn cpu_write_address(&self, address: usize) -> (usize, u8) {
        let offset = self.cpu_offset(address);
        let map_mask = self.seq.get(2) & 0x0F;
        if self.seq.get(4) & 0x08 != 0 {
            let plane = address & 3;
            return (offset, map_mask & (1 << plane));
        }
        if self.seq.get(4) & 0x04 == 0 {
            let parity_mask = if address & 1 == 0 { 0x05 } else { 0x0A };
            return (offset, map_mask & parity_mask);
        }
        (offset, map_mask)
    }

    pub fn simple_alu(&self) -> bool {
        self.gc.get(5) & 0x0B == 0
            && self.gc.get(3) & 0x1F == 0
            && self.gc.get(1) & 0x0F == 0
            && self.gc.get(8) == 0xFF
    }

    /// Decode the sequential write operation. Valid until VGA registers change.
    pub fn sequential_write(&self) -> Option<SequentialWrite> {
        (self.seq.get(4) & 0x0c == 4 && self.gc.get(6) & 2 == 0 && self.simple_alu())
            .then(|| SequentialWrite { mask: self.seq.get(2) & 15 })
    }

    /// Consecutive CPU writes with fixed, sequential planar addressing.
    /// Declining performs no accesses.
    pub fn write_sequential_span(&self, memory: Memory<'_>, address: usize,
        len: usize, read: impl FnMut(usize) -> u8) -> bool {
        let Some(write) = self.sequential_write() else { return false };
        if memory.len() < 4 * 65536 { return false; }
        write.write(memory, address, len, read);
        true
    }


    pub fn read(&self, memory: Memory<'_>, address: usize) -> u8 {
        let (offset, plane) = self.cpu_read_address(address);
        let layout = self.layout();
        let cur = core::array::from_fn(|p| memory.get(layout.index(p, offset)).unwrap());
        let mut gc = self.gc.read();
        gc[4] = plane as u8;
        let (data, latches) = planar_read(cur, &gc);
        self.latches.write(latches);
        self.latches_valid.set(1);
        data
    }
    pub fn write(&self, memory: Memory<'_>, address: usize, byte: u8) {
        let (offset, mask) = self.cpu_write_address(address);
        let layout = self.layout();
        if self.simple_alu() {
            for p in 0..4 { if mask & (1 << p) != 0 { memory.put(layout.index(p, offset), byte); } }
        } else {
            let cur = core::array::from_fn(|p| memory.get(layout.index(p, offset)).unwrap());
            let out = planar_write(cur, self.latches.read(), &self.gc.read(), mask, byte);
            for p in 0..4 { if out[p] != cur[p] { memory.put(layout.index(p, offset), out[p]); } }
        }
    }
    /// Register selection, sequential map-mask writes, and non-remapping
    /// Graphics Controller writes (`0x3CE`/`0x3CF`, excluding `GC[6]` and
    /// `GC[5]` shift/odd-even mode changes) cannot remap VRAM.
    pub fn mask_out(&self, port: u16, value: u16, word: bool) -> bool {
        let gc_write = |idx: u8, data: u8| -> bool {
            let idx = idx & 15;
            match idx {
                0..=4 | 7..=8 => {
                    self.gc.set(idx as usize, data);
                    true
                }
                5 if (data ^ self.gc.get(5)) & 0x70 == 0 => {
                    self.gc.set(5, data);
                    true
                }
                _ => false,
            }
        };
        match (port, word) {
            (0x3c4, false) => self.seq_index.set(value as u8),
            (0x3c4, true) if value & 31 == 2 && self.seq.get(4) & 12 == 4 => {
                self.seq_index.set(value as u8); self.seq.set(2, (value >> 8) as u8);
            }
            (0x3c5, false) if self.seq_index.get() & 31 == 2 && self.seq.get(4) & 12 == 4 => self.seq.set(2, value as u8),
            (0x3ce, false) => self.gc_index.set(value as u8),
            (0x3ce, true) => {
                if !gc_write(value as u8, (value >> 8) as u8) {
                    return false;
                }
                self.gc_index.set(value as u8);
            }
            (0x3cf, false) => {
                if !gc_write(self.gc_index.get(), value as u8) {
                    return false;
                }
            }
            _ => return false,
        }
        true
    }
    /// Non-remapping VGA port write (`0x3C0..=0x3DF`, byte or word).
    /// Returns `true` if handled completely without changing `cpu_aperture()`
    /// or `layout()`; returns `false` (leaving state unchanged) if Ring 0 must
    /// handle a mode/aperture remap or VBE compatibility write (`enabled == 0`).
    pub fn vga_out(&self, port: u16, value: u16, word: bool) -> bool {
        if !(0x3C0..=0x3DF).contains(&port) || (word && port == 0x3DF) {
            return false;
        }
        if self.enabled.get() == 0 {
            if self.display() != Display::Vga {
                if port == 0x3D4 {
                    let idx = value as u8;
                    self.crtc_index.set(idx);
                    if word && idx < 25 {
                        self.crtc.set(usize::from(idx), (value >> 8) as u8);
                    }
                    return true;
                }
                if port == 0x3D5 && !word {
                    let idx = self.crtc_index.get();
                    if idx < 25 {
                        self.crtc.set(usize::from(idx), value as u8);
                    }
                    return true;
                }
                if !word && matches!(port, 0x3C6..=0x3C9) {
                    let v = value as u8;
                    match port {
                        0x3C6 => self.dac_mask.set(v),
                        0x3C7 => {
                            self.dac_read_index.set(v);
                            self.dac_rsub.set(0);
                            self.dac_state.set(3);
                        }
                        0x3C8 => {
                            self.dac_index.set(v);
                            self.dac_wsub.set(0);
                            self.dac_state.set(0);
                        }
                        0x3C9 => {
                            let idx = self.dac_index.get();
                            let sub = self.dac_wsub.get();
                            self.dac.set(usize::from(idx) * 3 + usize::from(sub), self.dac_component(v));
                            let next_sub = sub + 1;
                            if next_sub == 3 {
                                self.dac_wsub.set(0);
                                self.dac_index.set(idx.wrapping_add(1));
                            } else {
                                self.dac_wsub.set(next_sub);
                            }
                        }
                        _ => {}
                    }
                    return true;
                }
                return true;
            }
            return false;
        }
        let sequential = self.seq.get(4) & 0x0C == 0x04;
        let can_write_byte = |p: u16, v: u8, seq_idx: u8, gc_idx: u8, crtc_idx: u8| -> bool {
            match p {
                0x3C0 | 0x3C2 | 0x3C4 | 0x3C6..=0x3C9 | 0x3CE | 0x3D4 | 0x3D8..=0x3DA => true,
                0x3C5 => match seq_idx & 0x1F {
                    0 | 1 | 3 => true,
                    2 => sequential || (v & 0x0F == self.seq.get(2) & 0x0F),
                    4 => (v ^ self.seq.get(4)) & 0x0C == 0,
                    _ => true,
                },
                0x3CF => match gc_idx & 0x0F {
                    0 | 2 | 7 => true,
                    1 | 3 | 4 | 8 => sequential || v == self.gc.get((gc_idx & 0x0F) as usize),
                    5 => {
                        let old = self.gc.get(5);
                        (v ^ old) & 0x70 == 0 && (sequential || (v ^ old) & 0x0B == 0)
                    }
                    6 => (v ^ self.gc.get(6)) & 0x0E == 0,
                    _ => true,
                },
                0x3D5 => {
                    let i = crtc_idx as usize;
                    !(i == 0x17 && (v ^ self.crtc.get(0x17)) & 0x40 != 0)
                }
                _ => false,
            }
        };
        let lo = value as u8;
        let seq_idx = if port == 0x3C4 { lo } else { self.seq_index.get() };
        let gc_idx = if port == 0x3CE { lo } else { self.gc_index.get() };
        let crtc_idx = if port == 0x3D4 { lo } else { self.crtc_index.get() };
        if !can_write_byte(port, lo, self.seq_index.get(), self.gc_index.get(), self.crtc_index.get()) {
            return false;
        }
        if word && !can_write_byte(port.wrapping_add(1), (value >> 8) as u8, seq_idx, gc_idx, crtc_idx) {
            return false;
        }
        let apply = |p: u16, v: u8| match p {
            0x3C0 => {
                if self.ac_pending_data.get() == 0 {
                    self.ac_index.set(v);
                    self.ac_pending_data.set(1);
                } else {
                    let i = (self.ac_index.get() & 0x1F) as usize;
                    if i < 21 {
                        self.ac.set(i, v);
                    }
                    self.ac_pending_data.set(0);
                }
            }
            0x3C2 => self.misc_output.set(v),
            0x3C4 => self.seq_index.set(v),
            0x3C5 => {
                let i = (self.seq_index.get() & 0x1F) as usize;
                if i < 5 {
                    self.seq.set(i, v);
                }
            }
            0x3C6 => self.dac_mask.set(v),
            0x3C7 => {
                self.dac_read_index.set(v);
                self.dac_rsub.set(0);
                self.dac_state.set(0x03);
            }
            0x3C8 => {
                self.dac_index.set(v);
                self.dac_wsub.set(0);
                self.dac_state.set(0x00);
            }
            0x3C9 => {
                let idx = self.dac_index.get();
                let sub = self.dac_wsub.get();
                self.dac.set(usize::from(idx) * 3 + usize::from(sub), v & 0x3F);
                let next_sub = sub + 1;
                if next_sub == 3 {
                    self.dac_wsub.set(0);
                    self.dac_index.set(idx.wrapping_add(1));
                } else {
                    self.dac_wsub.set(next_sub);
                }
            }
            0x3CE => self.gc_index.set(v),
            0x3CF => {
                let i = (self.gc_index.get() & 0x0F) as usize;
                if i < 9 {
                    self.gc.set(i, v);
                }
            }
            0x3D4 => self.crtc_index.set(v),
            0x3D5 => {
                let i = self.crtc_index.get() as usize;
                if i < 25 {
                    if i <= 0x07 && self.crtc.get(0x11) & 0x80 != 0 {
                        if i == 0x07 {
                            self.crtc.set(0x07, (self.crtc.get(0x07) & !0x10) | (v & 0x10));
                        }
                    } else {
                        self.crtc.set(i, v);
                    }
                }
            }
            0x3D8 => self.cga_mode_ctl.set(v),
            0x3D9 => self.cga_color_select.set(v),
            0x3DA => self.feature_ctl.set(v),
            _ => {}
        };
        apply(port, lo);
        if word {
            apply(port.wrapping_add(1), (value >> 8) as u8);
        }
        true
    }

    /// VGA port read (`0x3C0..=0x3DF`, excluding `0x3DA` Input Status #1 which
    /// requires the beam clock). Returns `None` if `enabled == 0` (VBE active)
    /// or `port == 0x3DA`.
    pub fn vga_in(&self, port: u16) -> Option<u8> {
        if !(0x3C0..=0x3DF).contains(&port) || port == 0x3DA {
            return None;
        }
        if self.enabled.get() == 0 {
            if self.display() != Display::Vga {
                return match port {
                    0x3D4 => Some(self.crtc_index.get()),
                    0x3D5 => {
                        let idx = self.crtc_index.get();
                        Some(if idx < 25 { self.crtc.get(usize::from(idx)) } else { 0xFF })
                    }
                    0x3C6 => Some(self.dac_mask.get()),
                    0x3C7 => Some(self.dac_state.get()),
                    0x3C8 => Some(self.dac_index.get()),
                    0x3C9 => {
                        let idx = self.dac_read_index.get();
                        let sub = self.dac_rsub.get();
                        let v = self.dac.get(usize::from(idx) * 3 + usize::from(sub));
                        let next_sub = sub + 1;
                        if next_sub == 3 {
                            self.dac_rsub.set(0);
                            self.dac_read_index.set(idx.wrapping_add(1));
                        } else {
                            self.dac_rsub.set(next_sub);
                        }
                        Some(v)
                    }
                    _ => Some(0xFF),
                };
            }
            return None;
        }
        Some(match port {
            0x3C0 => self.ac_index.get(),
            0x3C1 => {
                let i = (self.ac_index.get() & 0x1F) as usize;
                if i < 21 { self.ac.get(i) } else { 0 }
            }
            0x3C2 => 0,
            0x3C4 => self.seq_index.get(),
            0x3C5 => {
                let i = (self.seq_index.get() & 0x1F) as usize;
                if i < 5 { self.seq.get(i) } else { 0 }
            }
            0x3C6 => self.dac_mask.get(),
            0x3C7 => self.dac_state.get(),
            0x3C8 => self.dac_index.get(),
            0x3C9 => {
                let idx = self.dac_read_index.get();
                let sub = self.dac_rsub.get();
                let v = self.dac.get(usize::from(idx) * 3 + usize::from(sub));
                let next_sub = sub + 1;
                if next_sub == 3 {
                    self.dac_rsub.set(0);
                    self.dac_read_index.set(idx.wrapping_add(1));
                } else {
                    self.dac_rsub.set(next_sub);
                }
                v
            }
            0x3CA => self.feature_ctl.get(),
            0x3CC => self.misc_output.get(),
            0x3CE => self.gc_index.get(),
            0x3CF => {
                let i = (self.gc_index.get() & 0x0F) as usize;
                if i < 9 { self.gc.get(i) } else { 0 }
            }
            0x3D4 => self.crtc_index.get(),
            0x3D5 => {
                let i = self.crtc_index.get() as usize;
                if i < 25 { self.crtc.get(i) } else { 0 }
            }
            _ => 0xFF,
        })
    }

    /// Apply one VGA port byte write unconditionally (including aperture/layout
    /// remapping registers `SR[4]`, `GC[5]`, `GC[6]`, `CR17`).
    pub fn apply_port_byte(&self, port: u16, v: u8) {
        match port {
            0x3C0 => {
                if self.ac_pending_data.get() == 0 {
                    self.ac_index.set(v);
                    self.ac_pending_data.set(1);
                } else {
                    let i = (self.ac_index.get() & 0x1F) as usize;
                    if i < 21 {
                        self.ac.set(i, v);
                    }
                    self.ac_pending_data.set(0);
                }
            }
            0x3C2 => self.misc_output.set(v),
            0x3C4 => self.seq_index.set(v),
            0x3C5 => {
                let i = (self.seq_index.get() & 0x1F) as usize;
                if i < 5 {
                    self.seq.set(i, v);
                }
            }
            0x3C6 => self.dac_mask.set(v),
            0x3C7 => {
                self.dac_read_index.set(v);
                self.dac_rsub.set(0);
                self.dac_state.set(0x03);
            }
            0x3C8 => {
                self.dac_index.set(v);
                self.dac_wsub.set(0);
                self.dac_state.set(0x00);
            }
            0x3C9 => {
                let idx = self.dac_index.get();
                let sub = self.dac_wsub.get();
                self.dac.set(usize::from(idx) * 3 + usize::from(sub), v & 0x3F);
                let next_sub = sub + 1;
                if next_sub == 3 {
                    self.dac_wsub.set(0);
                    self.dac_index.set(idx.wrapping_add(1));
                } else {
                    self.dac_wsub.set(next_sub);
                }
            }
            0x3CE => self.gc_index.set(v),
            0x3CF => {
                let i = (self.gc_index.get() & 0x0F) as usize;
                if i < 9 {
                    self.gc.set(i, v);
                }
            }
            0x3D4 => self.crtc_index.set(v),
            0x3D5 => {
                let i = self.crtc_index.get() as usize;
                if i < 25 {
                    if i <= 0x07 && self.crtc.get(0x11) & 0x80 != 0 {
                        if i == 0x07 {
                            self.crtc.set(0x07, (self.crtc.get(0x07) & !0x10) | (v & 0x10));
                        }
                    } else {
                        self.crtc.set(i, v);
                    }
                }
            }
            0x3D8 => self.cga_mode_ctl.set(v),
            0x3D9 => self.cga_color_select.set(v),
            0x3DA => self.feature_ctl.set(v),
            _ => {}
        }
    }

    /// Full legacy VGA port write (`0x3C0..=0x3DF`, byte or word), returning
    /// `(old_aperture, new_aperture, Option<(old_layout, new_layout)>)` so Ring 3
    /// only invokes a kernel PTE-remap syscall when the aperture/layout actually changes.
    pub fn port_write_full(
        &self,
        port: u16,
        value: u16,
        word: bool,
    ) -> Option<(CpuAperture, CpuAperture, Option<(VramLayout, VramLayout)>)> {
        if self.enabled.get() == 0 || !(0x3C0..=0x3DF).contains(&port) {
            return None;
        }
        let old_aperture = self.cpu_aperture();
        let old_layout = self.layout();
        self.apply_port_byte(port, value as u8);
        if word {
            self.apply_port_byte(port.wrapping_add(1), (value >> 8) as u8);
        }
        let new_layout = self.layout();
        let new_aperture = self.cpu_aperture();
        let transition = (old_layout != new_layout).then_some((old_layout, new_layout));
        Some((old_aperture, new_aperture, transition))
    }

    /// Reinterpret a page-aligned shared 4 KiB buffer as `Registers`.
    pub fn from_page(page: &[core::sync::atomic::AtomicU8]) -> &Self {
        assert!(page.len() >= core::mem::size_of::<Self>());
        assert_eq!((page.as_ptr() as usize) % core::mem::align_of::<Self>(), 0);
        unsafe { &*(page.as_ptr().cast::<Self>()) }
    }
}
const _: () = assert!(core::mem::size_of::<Registers>() == 4096);

/// Decoded simple planar write, reusable between register changes. It never
/// reads latches or destination bytes; all writes use the canonical VGA layout.
#[derive(Clone, Copy)]
pub struct SequentialWrite { mask: u8 }
impl SequentialWrite {
    pub fn set_mask(&mut self, mask: u8) { self.mask = mask & 15; }

    #[inline(always)]
    pub fn write(self, memory: Memory<'_>, address: usize, len: usize,
        mut read: impl FnMut(usize) -> u8) {
        assert!(memory.len() >= 4 * 65536);
        for i in 0..len {
            let value = read(i);
            let offset = (address.wrapping_add(i) & 65535) * 4;
            // Fixed planes let the compiler use direct stores, without a
            // population count, inner loop, or repeated device-register reads.
            if self.mask & 1 != 0 { memory.put(offset, value); }
            if self.mask & 2 != 0 { memory.put(offset + 1, value); }
            if self.mask & 4 != 0 { memory.put(offset + 2, value); }
            if self.mask & 8 != 0 { memory.put(offset + 3, value); }
        }
    }
}

#[derive(Clone, Copy, Default)]
pub struct Report {
    pub cycles: u64,
    pub details: [[u32; 4]; 7],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ApertureRange {
    pub start_page: u16,
    pub end_page: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CpuAperture {
    None,
    Direct { range: ApertureRange, pages: u16 },
    Trapped { range: ApertureRange },
}

impl CpuAperture {
    /// Pack into a single `u32` for the `SYS_SIGRETURN(3)` aperture-remap syscall.
    pub fn pack(self) -> u32 {
        match self {
            Self::None => 0,
            Self::Direct { range, pages } => {
                (1u32 << 24)
                    | (u32::from(range.start_page & 0xFF))
                    | (u32::from(range.end_page & 0xFF) << 8)
                    | (u32::from(pages & 0xFF) << 16)
            }
            Self::Trapped { range } => {
                (2u32 << 24)
                    | (u32::from(range.start_page & 0xFF))
                    | (u32::from(range.end_page & 0xFF) << 8)
            }
        }
    }

    pub fn unpack(v: u32) -> Self {
        let range = ApertureRange {
            start_page: (v & 0xFF) as u16,
            end_page: ((v >> 8) & 0xFF) as u16,
        };
        match v >> 24 {
            1 => Self::Direct { range, pages: ((v >> 16) & 0xFF) as u16 },
            2 => Self::Trapped { range },
            _ => Self::None,
        }
    }
}


impl Registers {
    fn decoded_aperture(&self) -> ApertureRange {
        let (start_page, end_page) = match (self.gc.get(6) >> 2) & 3 {
            0 => (0xA0, 0xC0),
            1 => (0xA0, 0xB0),
            2 => (0xB0, 0xB8),
            _ => (0xB8, 0xC0),
        };
        ApertureRange { start_page, end_page }
    }

    fn direct_layout(&self) -> Option<VramLayout> {
        if !self.simple_alu() {
            return None;
        }
        // Chain-4 overrides both odd/even controls. A standard VGA exposes
        // only one 64K chained page even when GC6 decodes 128K.
        if self.seq.get(4) & 0x08 != 0 {
            return (self.seq.get(2) & 0x0F == 0x0F).then_some(self.layout());
        }
        // A direct odd/even alias is valid only for the conventional matched
        // read/write setup, compact word-mode offsets and plane set 0. Other
        // legal combinations remain trapped and use layout-aware indexing.
        let write_oe = self.seq.get(4) & 0x04 == 0;
        let read_oe = self.gc.get(5) & 0x10 != 0;
        if write_oe && read_oe
            && self.crtc.get(0x17) & 0x40 == 0
            && self.gc.get(6) & 0x02 != 0
            && self.seq.get(2) & 0x0F == 0x03
            && self.gc.get(4) & 0x02 == 0
        {
            return Some(self.layout());
        }
        None
    }

    pub fn cpu_aperture(&self) -> CpuAperture {
        if self.enabled.get() == 0 { return CpuAperture::None; }
        let range = self.decoded_aperture();
        match self.direct_layout() {
            Some(VramLayout::PlaneMinor) => CpuAperture::Direct {
                range,
                pages: 16.min(range.end_page - range.start_page),
            },
            Some(VramLayout::OddEven) => CpuAperture::Direct {
                range,
                pages: (range.end_page - range.start_page).min(32),
            },
            None => CpuAperture::Trapped { range },
        }
    }

    /// Publish the prepared aperture and write mode after programming VGA
    /// registers or installing their mappings. Mask-only hook writes leave
    /// the mode intact and the handler reads the current mask from SEQ[2].
    pub fn refresh_trap_mode(&self) {
        let aperture = if self.direct_layout().is_none() {
            let range = self.decoded_aperture();
            u32::from(range.start_page) | (u32::from(range.end_page) << 8)
        } else {
            0
        };
        let sequential = u32::from(self.sequential_write().is_some()) << 16;
        self.trap_mode_bits.set((1 << 31) | sequential | aperture);
    }

    fn trap_mode(&self) -> Option<(core::ops::Range<u32>, Option<SequentialWrite>)> {
        if self.enabled.get() == 0 { return None; }
        let bits = self.trap_mode_bits.get();
        if bits == 0 {
            let CpuAperture::Trapped { range } = self.cpu_aperture() else { return None };
            return Some(((u32::from(range.start_page) << 12)..(u32::from(range.end_page) << 12),
                self.sequential_write()));
        }
        let start = (bits & 255) << 12;
        let end = ((bits >> 8) & 255) << 12;
        if start == end { return None; }
        let write = (bits & (1 << 16) != 0).then(|| SequentialWrite { mask: self.seq.get(2) & 15 });
        Some((start..end, write))
    }

    /// Reset the same device allocation during a BIOS mode change.
    pub fn copy_from(&self, source: &Self) {
        macro_rules! byte { ($($field:ident),*) => { $(self.$field.set(source.$field.get());)* }; }
        macro_rules! bytes { ($($field:ident),*) => { $(self.$field.write(source.$field.read());)* }; }
        byte!(enabled, seq_index, gc_index, crtc_index, ac_index, ac_pending_data,
            dac_index, dac_state, dac_read_index, dac_rsub, dac_wsub,
            latches_valid, misc_output, feature_ctl,
            cga_mode_ctl, cga_color_select, dac_mask, dac_bits);
        bytes!(latches, seq, crtc, gc, ac, dac);
        self.svga.copy_from(&source.svga);
        self.refresh_trap_mode();
    }
}
/// Written by the executing CPU and read and cleared by its kernel owner.
/// Fixed-width atomics keep the same layout in the 32-bit VM and 64-bit host.
#[repr(C)]
pub struct Profile([Dword; 30]);
impl Profile {
    pub const fn new() -> Self { Self([const { Dword::new(0) }; 30]) }
    pub fn take(&self) -> Report {
        let mut report = Report { cycles: u64::from(self.0[0].get()) | (u64::from(self.0[1].get()) << 32), ..Report::default() };
        for (value, cell) in report.details.iter_mut().flatten().zip(&self.0[2..]) { *value = cell.get(); }
        for cell in &self.0 { cell.set(0); }
        report
    }
}
