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

#[repr(C)]
pub struct SvgaRegs {
    pub active: Byte,
    pub bpp: Byte,
    pub dac_bits: Byte,
    pub linear_mode: Byte,
    pub mode_number: Word,
    pub width: Word,
    pub height: Word,
    pub logical_pitch: Word,
    pub bank: Word,
    pub display_start_x: Word,
    pub display_start_y: Word,
    pub framebuffer_bytes: Dword,
    pub palette: Bytes<768>,
}

impl SvgaRegs {
    pub fn timing(&self) -> beam::Timing {
        let w = self.width.get().max(1);
        let h = self.height.get().max(1);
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

    #[inline]
    pub fn display_byte_offset(&self) -> usize {
        let step = usize::from(self.bpp.get().div_ceil(8));
        usize::from(self.display_start_y.get()) * usize::from(self.logical_pitch.get())
            + usize::from(self.display_start_x.get()) * step
    }

    #[inline]
    pub fn visible_frame_bytes(&self) -> usize {
        usize::from(self.logical_pitch.get()) * usize::from(self.height.get())
    }

    pub fn write_vbe_palette(&self, index: usize, b: u8, g: u8, r: u8) {
        if index >= 256 { return; }
        let scale = |v: u8| -> u8 {
            if self.dac_bits.get() == 8 {
                v
            } else {
                let c = v & 0x3F;
                (c << 2) | (c >> 4)
            }
        };
        let off = index * 3;
        self.palette.set(off, scale(r));
        self.palette.set(off + 1, scale(g));
        self.palette.set(off + 2, scale(b));
    }

    pub fn read_vbe_palette(&self, index: usize) -> [u8; 4] {
        if index >= 256 { return [0; 4]; }
        let unscale = |v: u8| -> u8 {
            if self.dac_bits.get() == 8 { v } else { v >> 2 }
        };
        let off = index * 3;
        let r = unscale(self.palette.get(off));
        let g = unscale(self.palette.get(off + 1));
        let b = unscale(self.palette.get(off + 2));
        [b, g, r, 0]
    }

    pub fn copy_from(&self, source: &Self) {
        self.active.set(source.active.get());
        self.bpp.set(source.bpp.get());
        self.dac_bits.set(source.dac_bits.get());
        self.linear_mode.set(source.linear_mode.get());
        self.mode_number.set(source.mode_number.get());
        self.width.set(source.width.get());
        self.height.set(source.height.get());
        self.logical_pitch.set(source.logical_pitch.get());
        self.bank.set(source.bank.get());
        self.display_start_x.set(source.display_start_x.get());
        self.display_start_y.set(source.display_start_y.get());
        self.framebuffer_bytes.set(source.framebuffer_bytes.get());
        self.palette.write(source.palette.read());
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
    #[doc(hidden)]
    pub trap_mode_bits: Dword,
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
    /// Authoritative beam timing for this register file, shared by Ring-3
    /// `0x3DA` polling, Ring-0 `LegacyVgaState::beam`, and `Scanout`.
    pub fn timing(&self) -> beam::Timing {
        if self.svga.active.get() != 0 {
            self.svga.timing()
        } else {
            beam::Timing::from_registers(
                self.misc_output.get(),
                &self.seq.read(),
                &self.crtc.read(),
            )
        }
    }

    /// Read port `0x3DA` (Input Status #1): resets the AC flip-flop in legacy
    /// mode and returns the beam status, or `None` if neither legacy VGA nor
    /// Ring-3 SVGA is active.
    pub fn read_input_status_1(&self, now_ns: u64) -> Option<u8> {
        let legacy_on = self.enabled.get() != 0;
        if !legacy_on && self.svga.active.get() == 0 {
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
        if self.enabled.get() == 0 {
            if self.svga.active.get() != 0 {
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
                            let c6 = v & 0x3F;
                            self.dac.set(usize::from(idx) * 3 + usize::from(sub), c6);
                            self.svga.palette.set(usize::from(idx) * 3 + usize::from(sub), (c6 << 2) | (c6 >> 4));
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
        if port == 0x3DA {
            return None;
        }
        if self.enabled.get() == 0 {
            if self.svga.active.get() != 0 {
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
                        let v = self.svga.palette.get(usize::from(idx) * 3 + usize::from(sub)) >> 2;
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
            cga_mode_ctl, cga_color_select, dac_mask);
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
