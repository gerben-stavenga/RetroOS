//! Ring-3 substitute video BIOS (`INT 10h` legacy services + teletype).
//!
//! Runs directly inside `DOS.DLL` against the process's `planar::Registers`
//! (`VGA_USER_REGS_BASE`), 256 KiB VGA plane store (`VGA_USER_VRAM_BASE`),
//! ROM fonts (`0xF0000 + ROM_FONT_8X{8,14,16}_OFF`), and BDA (`0x400..0x4FF`),
//! mapping/unmapping the `0xA0000`/`0xB8000` CPU aperture via standard
//! `mremap`/`mprotect`/`munmap` syscalls.
//!
//! When bare-metal `NativeVga` passthrough (or kernel VBE) is active, returns
//! `false` so the caller forwards `INT 10h` to the kernel's `bios-vga` driver.

use dos_abi::{
    LOW_MEM_SEL, ROM_FONT_8X8_OFF, ROM_FONT_8X14_OFF, ROM_FONT_8X16_OFF, ROM_SEL,
    VGA_USER_REGS_BASE, VGA_USER_VRAM_BASE,
};

use crate::burst::apply_vga_aperture;
use crate::irq::dos_data;
use crate::{flat_read_u8, flat_read_u16, flat_write_u8, flat_write_u16, flat_write_u32, ldt_read_sel};

const BDA_BASE: u32 = 0x0400;
const BDA_VIDEO_MODE: u32 = BDA_BASE + 0x49;
const BDA_COLUMNS: u32 = BDA_BASE + 0x4A;
const BDA_VIDEO_PAGE_SIZE: u32 = BDA_BASE + 0x4C;
const BDA_VIDEO_PAGE_START: u32 = BDA_BASE + 0x4E;
const BDA_CURSOR_POS: u32 = BDA_BASE + 0x50;
const BDA_CURSOR_SHAPE: u32 = BDA_BASE + 0x60;
const BDA_ACTIVE_PAGE: u32 = BDA_BASE + 0x62;
const BDA_CRTC_BASE: u32 = BDA_BASE + 0x63;
const BDA_CRT_MODE_CTL: u32 = BDA_BASE + 0x65;
const BDA_CRT_PALETTE: u32 = BDA_BASE + 0x66;
const BDA_ROWS_MINUS1: u32 = BDA_BASE + 0x84;
const BDA_CELL_HEIGHT: u32 = BDA_BASE + 0x85;

const ROM_BASE: u32 = 0x000F_0000;
const VRAM_TEXT: u32 = 0x000B_8000;
const TEXT_CURSOR_SHAPE: u16 = 0x0607;

#[inline]
fn vga_regs() -> &'static planar::Registers {
    unsafe { &*(VGA_USER_REGS_BASE as *const planar::Registers) }
}

#[inline]
fn vga_planes() -> planar::Memory<'static> {
    unsafe { planar::Memory::mapped(VGA_USER_VRAM_BASE as *mut u8, 4 * 65536) }
}

#[inline]
fn is_emulated_legacy() -> bool {
    if unsafe { core::ptr::read_volatile(&dos_data().native_vga) != 0 } {
        return false;
    }
    vga_regs().enabled.get() != 0
}

#[inline]
fn is_text_mode(mode: u8) -> bool {
    matches!(mode, 0..=3 | 7)
}

#[inline]
fn bda_video_mode() -> u8 {
    unsafe { flat_read_u8(BDA_VIDEO_MODE) & 0x7F }
}

fn rom_font_addr(glyph_h: u8) -> u32 {
    match glyph_h {
        8 => ROM_BASE + ROM_FONT_8X8_OFF,
        14 => ROM_BASE + ROM_FONT_8X14_OFF,
        _ => ROM_BASE + ROM_FONT_8X16_OFF,
    }
}

fn rom_font_slice(glyph_h: u8) -> &'static [u8] {
    let addr = rom_font_addr(glyph_h) as *const u8;
    let len = 256 * usize::from(glyph_h);
    unsafe { core::slice::from_raw_parts(addr, len) }
}

fn set_data_vector(vector: u32, addr: u32) {
    unsafe {
        flat_write_u16(vector * 4, (addr & 0xF) as u16);
        flat_write_u16(vector * 4 + 2, (addr >> 4) as u16);
    }
}

fn publish_active_font(glyph_h: u8) {
    set_data_vector(0x43, rom_font_addr(glyph_h));
}

fn video_page_size(mode: u8, columns: u16) -> u16 {
    match mode {
        0x04..=0x06 => 0x4000,
        0x0D => 0x2000,
        0x0E => 0x4000,
        0x0F | 0x10 => 0x8000,
        0x11 | 0x12 => 0xA000,
        0x13 => 0xFA00,
        _ => (columns * 25 * 2).next_multiple_of(2048),
    }
}

fn video_page_start(mode: u8, page: u8, size: u16) -> Option<(u16, u16)> {
    let offset = u32::from(page) * u32::from(size);
    if is_text_mode(mode) {
        (offset + u32::from(size) <= 0x8000).then_some((offset as u16, (offset / 2) as u16))
    } else if matches!(mode, 0x0D..=0x10) {
        (offset + u32::from(size) <= 0x10000).then_some((offset as u16, offset as u16))
    } else {
        (page == 0).then_some((0, 0))
    }
}

fn resolve_seg_off(is_rm: bool, use32: bool, seg: u16, off: u32) -> u32 {
    if is_rm {
        (u32::from(seg) << 4).wrapping_add(off & 0xFFFF)
    } else {
        let base = ldt_read_sel(seg).map_or(0, |d| {
            (((d >> 16) & 0xFFFF) | (((d >> 32) & 0xFF) << 16) | (((d >> 56) & 0xFF) << 24)) as u32
        });
        base.wrapping_add(if use32 { off } else { off & 0xFFFF })
    }
}

#[inline]
fn trapped_window(regs: &planar::Registers) -> Option<(u32, u32)> {
    match regs.cpu_aperture() {
        planar::CpuAperture::Trapped { range } => {
            Some((u32::from(range.start_page) * 4096, u32::from(range.end_page) * 4096))
        }
        _ => None,
    }
}

#[inline]
fn video_read_u8(regs: &planar::Registers, planes: planar::Memory<'_>, addr: u32) -> u8 {
    if let Some((start, end)) = trapped_window(regs)
        && addr >= start
        && addr < end
    {
        return regs.read(planes, (addr - start) as usize);
    }
    unsafe { flat_read_u8(addr) }
}

#[inline]
fn video_write_u8(regs: &planar::Registers, planes: planar::Memory<'_>, addr: u32, val: u8) {
    if let Some((start, end)) = trapped_window(regs)
        && addr >= start
        && addr < end
    {
        regs.write(planes, (addr - start) as usize, val);
    } else {
        unsafe { flat_write_u8(addr, val) };
    }
}

#[inline]
fn video_read_u16(regs: &planar::Registers, planes: planar::Memory<'_>, addr: u32) -> u16 {
    let lo = video_read_u8(regs, planes, addr);
    let hi = video_read_u8(regs, planes, addr + 1);
    u16::from_le_bytes([lo, hi])
}

#[inline]
fn video_write_u16(regs: &planar::Registers, planes: planar::Memory<'_>, addr: u32, val: u16) {
    let [lo, hi] = val.to_le_bytes();
    video_write_u8(regs, planes, addr, lo);
    video_write_u8(regs, planes, addr + 1, hi);
}

#[inline]
fn bios_write_crtc(regs: &planar::Registers, index: u8, value: u8) {
    regs.crtc_index.set(index);
    regs.crtc.set(usize::from(index), value);
}

#[inline]
fn cursor_of(page: u8) -> (u32, u32) {
    let pos = unsafe { flat_read_u16(BDA_CURSOR_POS + u32::from(page & 7) * 2) };
    (u32::from(pos >> 8), u32::from(pos & 0xFF))
}

#[inline]
fn text_cell(page: u8, row: u32, col: u32) -> u32 {
    let cols = u32::from(unsafe { flat_read_u16(BDA_COLUMNS) });
    let page_size = u32::from(unsafe { flat_read_u16(BDA_VIDEO_PAGE_SIZE) });
    VRAM_TEXT + u32::from(page & 7) * page_size + (row * cols + col) * 2
}

fn sync_cursor_position(regs: &planar::Registers) {
    if !is_text_mode(bda_video_mode()) {
        return;
    }
    let page = unsafe { flat_read_u8(BDA_ACTIVE_PAGE) };
    let (row, col) = cursor_of(page);
    let cols = u32::from(unsafe { flat_read_u16(BDA_COLUMNS) });
    let page_size = u32::from(unsafe { flat_read_u16(BDA_VIDEO_PAGE_SIZE) });
    let address = (u32::from(page & 7) * page_size / 2 + row * cols + col) as u16;
    bios_write_crtc(regs, 0x0E, (address >> 8) as u8);
    bios_write_crtc(regs, 0x0F, address as u8);
}

fn cursor_scanlines(shape: u16, height: u16) -> (u8, u8) {
    let mut start = (shape >> 8) as u8;
    let mut end = shape as u8;
    if height > 8 && end < 8 && start < 0x20 {
        start = if end == start + 1 {
            ((u16::from(end) + 1) * height / 8 - 2) as u8
        } else {
            ((u16::from(start) + 1) * height / 8 - 1) as u8
        };
        end = ((u16::from(end) + 1) * height / 8 - 1) as u8;
    }
    (start, end)
}

fn sync_cursor_shape(regs: &planar::Registers) {
    if !is_text_mode(bda_video_mode()) {
        return;
    }
    let shape = unsafe { flat_read_u16(BDA_CURSOR_SHAPE) };
    let height = unsafe { flat_read_u16(BDA_CELL_HEIGHT) };
    let (start, end) = cursor_scanlines(shape, height);
    bios_write_crtc(regs, 0x0A, start);
    bios_write_crtc(regs, 0x0B, end);
}

fn bios_draw_glyph(
    regs: &planar::Registers,
    planes: planar::Memory<'_>,
    ch: u8,
    col: u32,
    row: u32,
    fg: u8,
) -> bool {
    let snapshot = planar::Regs {
        crtc: regs.crtc.read(),
        seq: regs.seq.read(),
        gc: regs.gc.read(),
        misc: regs.misc_output.get(),
    };
    let mode = match planar::classify(&snapshot) {
        None | Some(planar::VgaMode::Text { .. })
        | Some(planar::VgaMode::ModeX { .. })
        | Some(planar::VgaMode::LinearSvga { .. }) => return false,
        Some(planar::VgaMode::Cga4) => 0x04u8,
        Some(planar::VgaMode::Cga2) => 0x06,
        Some(planar::VgaMode::Mode13h) => 0x13,
        Some(planar::VgaMode::Planar16 { w, h, .. }) => match (w, h) {
            (_, 351..) => 0x12,
            (_, 201..) => 0x10,
            (..=320, _) => 0x0D,
            _ => 0x0E,
        },
    };
    let cell_h: u32 = match mode {
        0x0F | 0x10 => 14,
        0x11 | 0x12 => 16,
        0x04 | 0x05 | 0x06 | 0x0D | 0x0E | 0x13 => 8,
        _ => return false,
    };
    let font = rom_font_slice(cell_h as u8);
    let glyph_base = usize::from(ch) * (cell_h as usize);
    let (px0, py0) = (col * 8, row * cell_h);

    match mode {
        0x13 => {
            for gy in 0..cell_h {
                let bits = font[glyph_base + gy as usize];
                let py = py0 + gy;
                for gx in 0..8u32 {
                    let color = if bits & (0x80 >> gx) != 0 { fg } else { 0 };
                    video_write_u8(regs, planes, 0xA0000 + py * 320 + px0 + gx, color);
                }
            }
        }
        0x04 | 0x05 => {
            for gy in 0..8u32 {
                let bits = font[glyph_base + gy as usize];
                let py = py0 + gy;
                let bank = 0xB8000 + (py & 1) * 0x2000 + (py >> 1) * 80;
                for gx in 0..8u32 {
                    let px = px0 + gx;
                    let color = if bits & (0x80 >> gx) != 0 { fg & 0x03 } else { 0 };
                    let off = bank + px / 4;
                    let shift = 6 - (px & 3) * 2;
                    let mut b = video_read_u8(regs, planes, off);
                    b = (b & !(0x03 << shift)) | (color << shift);
                    video_write_u8(regs, planes, off, b);
                }
            }
        }
        0x06 => {
            for gy in 0..8u32 {
                let bits = font[glyph_base + gy as usize];
                let py = py0 + gy;
                let bank = 0xB8000 + (py & 1) * 0x2000 + (py >> 1) * 80;
                for gx in 0..8u32 {
                    let px = px0 + gx;
                    let off = bank + px / 8;
                    let mask = 0x80u8 >> (px & 7);
                    let mut b = video_read_u8(regs, planes, off);
                    if bits & (0x80 >> gx) != 0 { b |= mask; } else { b &= !mask; }
                    video_write_u8(regs, planes, off, b);
                }
            }
        }
        0x0D..=0x12 => {
            let layout = regs.layout();
            let width: u32 = if mode == 0x0D { 320 } else { 640 };
            let rb = if regs.crtc.get(0x13) != 0 {
                u32::from(regs.crtc.get(0x13)) * 2
            } else {
                width / 8
            };
            for gy in 0..cell_h {
                let bits = font[glyph_base + gy as usize];
                let py = py0 + gy;
                for gx in 0..8u32 {
                    let px = px0 + gx;
                    let color = if bits & (0x80 >> gx) != 0 { fg & 0x0F } else { 0 };
                    let byte_off = (py * rb + px / 8) as usize;
                    let mask = 0x80u8 >> (px & 7);
                    for p in 0..4usize {
                        let index = layout.index(p, byte_off);
                        let mut byte = planes.get(index).unwrap();
                        if (color >> p) & 1 != 0 { byte |= mask; } else { byte &= !mask; }
                        planes.put(index, byte);
                    }
                }
            }
        }
        _ => return false,
    }
    true
}

fn scroll_text_page(regs: &planar::Registers, planes: planar::Memory<'_>, page: u8, cols: u16, max_row: u8) {
    if !is_text_mode(bda_video_mode()) {
        return;
    }
    let cols = u32::from(cols);
    let rows = u32::from(max_row) + 1;
    let base = text_cell(page, 0, 0);
    for r in 1..rows {
        for c in 0..cols {
            let v = video_read_u16(regs, planes, base + (r * cols + c) * 2);
            video_write_u16(regs, planes, base + ((r - 1) * cols + c) * 2, v);
        }
    }
    let attr = video_read_u16(regs, planes, base + ((rows - 1) * cols) * 2) & 0xFF00;
    for c in 0..cols {
        video_write_u16(regs, planes, base + ((rows - 1) * cols + c) * 2, attr | u16::from(b' '));
    }
}

pub(crate) fn teletype_emulated(ch: u8, fg: u8) -> bool {
    if !is_emulated_legacy() {
        return false;
    }
    let regs = vga_regs();
    let planes = vga_planes();
    let page = unsafe { flat_read_u8(BDA_ACTIVE_PAGE) };
    let pos_addr = BDA_CURSOR_POS + u32::from(page & 7) * 2;
    let pos = unsafe { flat_read_u16(pos_addr) };
    let (mut row, mut col) = (u32::from(pos >> 8), u32::from(pos & 0xFF));
    let cols = unsafe { flat_read_u16(BDA_COLUMNS) };
    match ch {
        b'\r' => col = 0,
        b'\n' => row += 1,
        0x08 => col = col.saturating_sub(1),
        _ => {
            if !bios_draw_glyph(regs, planes, ch, col, row, fg) {
                let at = text_cell(page, row, col);
                video_write_u8(regs, planes, at, ch);
            }
            col += 1;
            if col >= u32::from(cols) {
                col = 0;
                row += 1;
            }
        }
    }
    let max_row = unsafe { flat_read_u8(BDA_ROWS_MINUS1) };
    if row > u32::from(max_row) {
        scroll_text_page(regs, planes, page, cols, max_row);
        row = u32::from(max_row);
    }
    unsafe { flat_write_u16(pos_addr, ((row << 8) | col) as u16) };
    sync_cursor_position(regs);
    true
}

fn scroll_window(
    regs: &planar::Registers,
    planes: planar::Memory<'_>,
    eax: u32,
    ebx: u32,
    ecx: u32,
    edx: u32,
    up: bool,
) {
    if !is_text_mode(bda_video_mode()) {
        return;
    }
    let cols = u32::from(unsafe { flat_read_u16(BDA_COLUMNS) });
    let rows = u32::from(unsafe { flat_read_u8(BDA_ROWS_MINUS1) }) + 1;
    let top = (ecx >> 8) & 0xFF;
    let left = ecx & 0xFF;
    let bottom = ((edx >> 8) & 0xFF).min(rows - 1);
    let right = (edx & 0xFF).min(cols - 1);
    if top > bottom || left > right {
        return;
    }
    let height = bottom - top + 1;
    let lines = eax & 0xFF;
    let n = if lines == 0 || lines > height { height } else { lines };
    let blank = (((ebx >> 8) as u16 & 0xFF) << 8) | 0x20;
    let page = unsafe { flat_read_u8(BDA_ACTIVE_PAGE) };
    for i in 0..height {
        let dst = if up { top + i } else { bottom - i };
        let src = if up { dst.checked_add(n) } else { dst.checked_sub(n) }
            .filter(|r| (top..=bottom).contains(r));
        for c in left..=right {
            let val = match src {
                Some(s) => video_read_u16(regs, planes, text_cell(page, s, c)),
                None => blank,
            };
            video_write_u16(regs, planes, text_cell(page, dst, c), val);
        }
    }
}

fn set_emulated_mode(regs: &planar::Registers, planes: planar::Memory<'_>, mode: u8, clear: bool) {
    let old_ap = regs.cpu_aperture();
    let old_layout = regs.layout();
    if let Some(r) = planar::bios_mode_regs(mode) {
        regs.misc_output.set(r.misc);
        regs.seq.write(r.seq);
        regs.gc.write(r.gc);
        regs.crtc.write(r.crtc);
        if mode == 0x13 {
            regs.ac.set(0x13, 0);
        }
    }
    let new_layout = regs.layout();
    if old_layout != new_layout {
        planar::VramLayout::transition_memory(planes, old_layout, new_layout);
    }
    if matches!(mode, 0x0D..=0x12) {
        regs.dac.write(if matches!(mode, 0x0D | 0x0E) {
            planar::ega_200line_dac()
        } else {
            planar::ega_dac()
        });
    } else if clear {
        regs.dac.write(if matches!(mode, 0..=3 | 7) {
            planar::ega_dac()
        } else {
            planar::fallback_palette()
        });
    }
    if matches!(mode, 0..=3 | 7) {
        regs.ac.write_range(0, &planar::VGA_TEXT_AC_PALETTE);
        regs.ac.set(0x10, regs.ac.get(0x10) & !0x80);
        regs.ac.set(0x12, 0x0F);
        regs.ac.set(0x14, 0);
    }
    if matches!(mode, 0x0D..=0x12) {
        const EGA_AC_NORMAL: [u8; 16] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x14, 0x07,
            0x38, 0x39, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F,
        ];
        const EGA_AC_200LINE: [u8; 16] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
            0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        ];
        let ac = if matches!(mode, 0x0D | 0x0E) { &EGA_AC_200LINE } else { &EGA_AC_NORMAL };
        regs.ac.write_range(0, ac);
        regs.ac.set(0x10, regs.ac.get(0x10) & !0x80);
        regs.ac.set(0x12, 0x0F);
        regs.ac.set(0x13, 0x00);
        regs.ac.set(0x14, 0x00);
    }
    if clear {
        planes.fill(0);
    }
    if matches!(mode, 0..=3 | 7) {
        planes.load_font(regs.layout(), 0, 0, rom_font_slice(16), 16);
    }
    let new_ap = regs.cpu_aperture();
    if old_ap != new_ap {
        apply_vga_aperture(old_ap, new_ap);
    }
    regs.refresh_trap_mode();
}

fn bios_clear_framebuffer(regs: &planar::Registers, planes: planar::Memory<'_>, mode: u8) {
    if matches!(mode, 0x0D..=0x12) {
        return;
    }
    let (base, len) = if mode == 0x13 { (0xA0000u32, 320 * 200) } else { (0xB8000u32, 32768) };
    if matches!(mode, 4..=6 | 0x13) {
        for off in 0..len {
            video_write_u8(regs, planes, base + off, 0);
        }
    } else {
        for off in (0..len).step_by(2) {
            video_write_u16(regs, planes, base + off, 0x0720);
        }
    }
}

fn vga_ac_write(regs: &planar::Registers, idx: u8, val: u8) {
    regs.ac_pending_data.set(0);
    let _ = regs.vga_out(0x3C0, u16::from(idx), false);
    let _ = regs.vga_out(0x3C0, u16::from(val), false);
    let _ = regs.vga_out(0x3C0, 0x20, false);
}

fn set_cga_compat_palette(regs: &planar::Registers, function: u8, value: u8) {
    match function {
        0 => {
            let mut background = value & 0x0F;
            if background & 0x08 != 0 {
                background += 0x08;
            }
            vga_ac_write(regs, 0, background);
            for idx in 1..4u8 {
                let old = regs.ac.get(usize::from(idx));
                vga_ac_write(regs, idx, (old & !0x10) | (value & 0x10));
            }
        }
        1 => {
            for idx in 1..4u8 {
                let old = regs.ac.get(usize::from(idx));
                vga_ac_write(regs, idx, (old & !1) | (value & 1));
            }
        }
        _ => {}
    }
}

fn translate_rm_low_pointer(seg: u16, off: u16) -> (u16, u16) {
    if seg == 0xF000 {
        (ROM_SEL, off)
    } else {
        let linear = (u32::from(seg) << 4) + u32::from(off);
        if linear < 0x10000 {
            (LOW_MEM_SEL, linear as u16)
        } else {
            (seg, off)
        }
    }
}

fn font_service(
    regs: &planar::Registers,
    planes: planar::Memory<'_>,
    is_rm: bool,
    use32: bool,
    eax: &mut u32,
    ebx: &mut u32,
    ecx: &mut u32,
    edx: &mut u32,
    ebp: &mut u32,
    es: &mut u16,
) {
    let subfn = (*eax & 0xFF) as u8;
    if subfn == 0x30 {
        let bh = ((*ebx >> 8) & 0xFF) as u8;
        let addr = match bh {
            0x00 => {
                let off = unsafe { flat_read_u16(0x1F * 4) };
                let seg = unsafe { flat_read_u16(0x1F * 4 + 2) };
                (u32::from(seg) << 4) + u32::from(off)
            }
            0x01 => {
                let off = unsafe { flat_read_u16(0x43 * 4) };
                let seg = unsafe { flat_read_u16(0x43 * 4 + 2) };
                (u32::from(seg) << 4) + u32::from(off)
            }
            0x02 | 0x05 => ROM_BASE + ROM_FONT_8X14_OFF,
            0x03 => ROM_BASE + ROM_FONT_8X8_OFF,
            0x04 => ROM_BASE + ROM_FONT_8X8_OFF + 128 * 8,
            0x06 | 0x07 => ROM_BASE + ROM_FONT_8X16_OFF,
            _ => return,
        };
        let rm_seg = (addr >> 4) as u16;
        let rm_off = (addr & 0xF) as u16;
        let (out_es, out_bp) = if is_rm {
            (rm_seg, rm_off)
        } else {
            translate_rm_low_pointer(rm_seg, rm_off)
        };
        *es = out_es;
        *ebp = (*ebp & !0xFFFF) | u32::from(out_bp);
        let glyph_h = unsafe { flat_read_u16(BDA_CELL_HEIGHT) };
        *ecx = (*ecx & !0xFFFF) | u32::from(glyph_h & 0xFF);
        let rows_minus1 = unsafe { flat_read_u8(BDA_ROWS_MINUS1) };
        *edx = (*edx & !0xFF) | u32::from(rows_minus1);
        return;
    }

    let map = usize::from((*ebx & 7) as u8);
    let set_geometry = matches!(subfn, 0x10 | 0x11 | 0x12 | 0x14);
    let (first, glyph_h): (usize, usize) = match subfn {
        0x00 | 0x10 => {
            let glyph_h = usize::from(((*ebx >> 8) & 0xFF) as u8);
            let count = match (*ecx & 0xFFFF) as u16 {
                0 => 256,
                n => usize::from(n),
            };
            let first = usize::from((*edx & 0xFFFF) as u16);
            if glyph_h == 0 || glyph_h > 32 || first + count > 256 {
                return;
            }
            let src = resolve_seg_off(is_rm, use32, *es, *ebp);
            let font = unsafe { core::slice::from_raw_parts(src as *const u8, count * glyph_h) };
            planes.load_font(regs.layout(), map, first, font, glyph_h);
            (first, glyph_h)
        }
        0x01 | 0x11 => {
            planes.load_font(regs.layout(), map, 0, rom_font_slice(14), 14);
            (0, 14)
        }
        0x02 | 0x12 => {
            planes.load_font(regs.layout(), map, 0, rom_font_slice(8), 8);
            (0, 8)
        }
        0x04 | 0x14 => {
            planes.load_font(regs.layout(), map, 0, rom_font_slice(16), 16);
            (0, 16)
        }
        0x03 => {
            regs.seq.set(3, (*ebx & 0xFF) as u8);
            return;
        }
        _ => return,
    };
    let _ = first;

    if set_geometry {
        let visible = if glyph_h == 14 { 350u16 } else { 400u16 };
        let end = visible - 1;
        regs.crtc.set(9, (regs.crtc.get(9) & 0xE0) | (glyph_h as u8 - 1));
        regs.crtc.set(0x12, end as u8);
        regs.crtc.set(
            7,
            (regs.crtc.get(7) & !0x42)
                | (((end >> 8) as u8 & 1) << 1)
                | (((end >> 9) as u8 & 1) << 6),
        );
        let rows: u8 = if glyph_h == 8 { 50 } else { 25 };
        unsafe {
            flat_write_u8(BDA_ROWS_MINUS1, rows - 1);
            flat_write_u16(BDA_CELL_HEIGHT, glyph_h as u16);
            flat_write_u16(BDA_CURSOR_SHAPE, ((glyph_h as u16 - 2) << 8) | (glyph_h as u16 - 1));
            let cols = flat_read_u16(BDA_COLUMNS);
            flat_write_u16(BDA_VIDEO_PAGE_SIZE, (cols * u16::from(rows) * 2).next_multiple_of(2048));
        }
        publish_active_font(glyph_h as u8);
        sync_cursor_shape(regs);
        sync_cursor_position(regs);
    }
}

fn state_info(is_rm: bool, use32: bool, eax: &mut u32, ebx: u32, edi: u32, es: u16) {
    if (ebx & 0xFFFF) != 0 {
        return;
    }
    let lin = resolve_seg_off(is_rm, use32, es, edi);
    unsafe { core::ptr::write_bytes(lin as *mut u8, 0, 64) };
    let mode = bda_video_mode();
    let columns = unsafe { flat_read_u16(BDA_COLUMNS) };
    let rows_minus1 = unsafe { flat_read_u8(BDA_ROWS_MINUS1) };
    let rows = rows_minus1 + 1;
    let (regen_len, colours, pages) = match mode {
        0x13 => (0xFA00u16, 256u16, 1u8),
        0x0D => (0x2000, 16, 8),
        0x0E => (0x4000, 16, 4),
        0x0F => (0x8000, 2, 2),
        0x10 => (0x8000, 16, 2),
        0x11 => (0x9600, 2, 1),
        0x12 => (0x9600, 16, 1),
        4 | 5 => (0x4000, 4, 1),
        6 => (0x4000, 2, 1),
        _ => (if columns > 40 { 0x1000 } else { 0x0800 }, if mode == 7 { 1 } else { 16 }, 8),
    };
    unsafe {
        flat_write_u32(lin, dos_data().video_static_info);
        flat_write_u8(lin + 0x04, mode);
        flat_write_u16(lin + 0x05, columns);
        flat_write_u16(lin + 0x07, regen_len);
        flat_write_u16(lin + 0x09, 0);
        for page in 0..8u32 {
            let pos = flat_read_u16(BDA_CURSOR_POS + page * 2);
            flat_write_u16(lin + 0x0B + page * 2, pos);
        }
        let shape = flat_read_u16(BDA_CURSOR_SHAPE);
        flat_write_u8(lin + 0x1B, shape as u8);
        flat_write_u8(lin + 0x1C, (shape >> 8) as u8);
        flat_write_u8(lin + 0x1D, flat_read_u8(BDA_ACTIVE_PAGE));
        flat_write_u16(lin + 0x1E, flat_read_u16(BDA_CRTC_BASE));
        flat_write_u8(lin + 0x20, flat_read_u8(BDA_CRT_MODE_CTL));
        flat_write_u8(lin + 0x21, flat_read_u8(BDA_CRT_PALETTE));
        flat_write_u8(lin + 0x22, rows);
        flat_write_u16(lin + 0x23, flat_read_u16(BDA_CELL_HEIGHT));
        flat_write_u8(lin + 0x25, 0x08);
        flat_write_u8(lin + 0x26, 0x00);
        flat_write_u16(lin + 0x27, colours);
        flat_write_u8(lin + 0x29, pages);
        flat_write_u8(
            lin + 0x2A,
            match mode {
                0x11 | 0x12 => 3,
                0x0F | 0x10 => 1,
                4..=6 | 0x0D | 0x0E | 0x13 => 0,
                _ => 2,
            },
        );
        flat_write_u8(lin + 0x2B, 0);
        flat_write_u8(lin + 0x2C, 0);
        flat_write_u8(lin + 0x2D, if is_text_mode(mode) { 0x21 } else { 0x01 });
        flat_write_u8(lin + 0x31, 3);
    }
    *eax = (*eax & !0xFF) | 0x1B;
}

/// Handle legacy `INT 10h` in Ring 3 when emulated legacy VGA is active.
/// Returns `false` if bare-metal `NativeVga` or VBE (`AH=4Fh` / active SVGA)
/// must handle the call in the kernel.
#[allow(clippy::too_many_arguments)]
pub(crate) fn handle_int10(
    is_rm: bool,
    use32: bool,
    eax: &mut u32,
    ebx: &mut u32,
    ecx: &mut u32,
    edx: &mut u32,
    edi: u32,
    ebp: &mut u32,
    es: &mut u16,
) -> bool {
    let ax = (*eax & 0xFFFF) as u16;
    let ah = (ax >> 8) as u8;
    if ah == 0x4F || !is_emulated_legacy() {
        return false;
    }
    let regs = vga_regs();
    let planes = vga_planes();
    match ah {
        0x00 => {
            let mode = (ax & 0x7F) as u8;
            let clear = ax & 0x80 == 0;
            let mode_ctl: u8 = match mode {
                0 => 0x2C, 1 => 0x28, 2 => 0x2D, 4 => 0x2A, 5 => 0x2E, 6 => 0x1E, _ => 0x29,
            };
            let palette: u8 = if mode == 6 { 0x3F } else { 0x30 };

            set_emulated_mode(regs, planes, mode, clear);
            let _ = regs.port_write_full(0x3D8, u16::from(mode_ctl), false);
            let _ = regs.port_write_full(0x3D9, u16::from(palette), false);
            if clear {
                bios_clear_framebuffer(regs, planes, mode);
            }

            let cols: u16 = match mode {
                0 | 1 | 4 | 5 | 0x0D | 0x13 => 40,
                _ => 80,
            };
            let cell_height: u16 = match mode {
                4 | 5 | 6 | 0x0D | 0x0E | 0x13 => 8,
                0x0F | 0x10 => 14,
                _ => 16,
            };
            unsafe {
                flat_write_u8(BDA_VIDEO_MODE, mode);
                flat_write_u16(BDA_COLUMNS, cols);
                flat_write_u8(BDA_ROWS_MINUS1, if matches!(mode, 0x11 | 0x12) { 29 } else { 24 });
                flat_write_u16(BDA_CELL_HEIGHT, cell_height);
                flat_write_u8(BDA_ACTIVE_PAGE, 0);
                flat_write_u16(BDA_VIDEO_PAGE_START, 0);
                flat_write_u16(BDA_VIDEO_PAGE_SIZE, video_page_size(mode, cols));
                flat_write_u16(BDA_CRTC_BASE, if mode == 7 { 0x3B4 } else { 0x3D4 });
                for page in 0..8u32 {
                    flat_write_u16(BDA_CURSOR_POS + page * 2, 0);
                }
                flat_write_u16(
                    BDA_CURSOR_SHAPE,
                    if is_text_mode(mode) { TEXT_CURSOR_SHAPE } else { 0 },
                );
                flat_write_u8(BDA_CRT_MODE_CTL, mode_ctl);
                flat_write_u8(BDA_CRT_PALETTE, palette);
            }
            publish_active_font(cell_height as u8);
            sync_cursor_shape(regs);
            sync_cursor_position(regs);
        }
        0x01 => {
            unsafe { flat_write_u16(BDA_CURSOR_SHAPE, (*ecx & 0xFFFF) as u16) };
            sync_cursor_shape(regs);
        }
        0x02 => {
            let page = ((*ebx >> 8) & 7) as u8;
            unsafe { flat_write_u16(BDA_CURSOR_POS + u32::from(page) * 2, (*edx & 0xFFFF) as u16) };
            if page == unsafe { flat_read_u8(BDA_ACTIVE_PAGE) } {
                sync_cursor_position(regs);
            }
        }
        0x03 => {
            let page = ((*ebx >> 8) & 7) as u8;
            let pos = unsafe { flat_read_u16(BDA_CURSOR_POS + u32::from(page) * 2) };
            let shape = unsafe { flat_read_u16(BDA_CURSOR_SHAPE) };
            *edx = (*edx & !0xFFFF) | u32::from(pos);
            *ecx = (*ecx & !0xFFFF) | u32::from(shape);
        }
        0x05 => {
            let page = (ax & 7) as u8;
            let mode = bda_video_mode();
            let size = unsafe { flat_read_u16(BDA_VIDEO_PAGE_SIZE) };
            if let Some((offset, start)) = video_page_start(mode, page, size) {
                unsafe {
                    flat_write_u8(BDA_ACTIVE_PAGE, page);
                    flat_write_u16(BDA_VIDEO_PAGE_START, offset);
                }
                bios_write_crtc(regs, 0x0C, (start >> 8) as u8);
                bios_write_crtc(regs, 0x0D, start as u8);
                sync_cursor_position(regs);
            }
        }
        0x06 | 0x07 => scroll_window(regs, planes, *eax, *ebx, *ecx, *edx, ah == 0x06),
        0x08 => {
            let page = ((*ebx >> 8) & 7) as u8;
            let (row, col) = cursor_of(page);
            let cell = if is_text_mode(bda_video_mode()) {
                video_read_u16(regs, planes, text_cell(page, row, col))
            } else {
                0x0720
            };
            *eax = (*eax & !0xFFFF) | u32::from(cell);
        }
        0x09 | 0x0A => {
            let ch = (ax & 0xFF) as u8;
            let page = ((*ebx >> 8) & 7) as u8;
            let attr = (*ebx & 0xFF) as u8;
            let count = u32::from(((*ecx & 0xFFFF) as u16).max(1));
            let (row, col) = cursor_of(page);
            let cols = u32::from(unsafe { flat_read_u16(BDA_COLUMNS) });
            let rows = u32::from(unsafe { flat_read_u8(BDA_ROWS_MINUS1) }) + 1;
            for i in 0..count {
                let (r, c) = (row + (col + i) / cols, (col + i) % cols);
                if r >= rows {
                    break;
                }
                if !bios_draw_glyph(regs, planes, ch, c, r, attr) {
                    let at = text_cell(page, r, c);
                    if ah == 0x09 {
                        video_write_u16(regs, planes, at, u16::from_le_bytes([ch, attr]));
                    } else {
                        video_write_u8(regs, planes, at, ch);
                    }
                }
            }
        }
        0x0B => {
            let bh = ((*ebx >> 8) & 0xFF) as u8;
            let bl = (*ebx & 0xFF) as u8;
            let old = unsafe { flat_read_u8(BDA_CRT_PALETTE) };
            let new = if bh == 0 {
                (old & 0xE0) | (bl & 0x1F)
            } else {
                (old & !0x20) | ((bl & 1) << 5)
            };
            unsafe { flat_write_u8(BDA_CRT_PALETTE, new) };
            let _ = regs.port_write_full(0x3D9, u16::from(new), false);
            set_cga_compat_palette(regs, bh, bl);
        }
        0x0E => {
            let _ = teletype_emulated((ax & 0xFF) as u8, (*ebx & 0xFF) as u8);
        }
        0x0F => {
            let mode = bda_video_mode();
            let cols = unsafe { flat_read_u16(BDA_COLUMNS) };
            let page = unsafe { flat_read_u8(BDA_ACTIVE_PAGE) };
            *eax = (*eax & !0xFFFF) | u32::from((cols << 8) | u16::from(mode));
            *ebx = (*ebx & !0xFF00) | (u32::from(page) << 8);
        }
        0x10 => {
            let subfn = (ax & 0xFF) as u8;
            match subfn {
                0x00 => {
                    let idx = (*ebx & 0x1F) as u8;
                    let val = ((*ebx >> 8) & 0xFF) as u8;
                    vga_ac_write(regs, idx, val);
                }
                0x01 => {
                    let val = ((*ebx >> 8) & 0xFF) as u8;
                    vga_ac_write(regs, 0x11, val);
                }
                0x02 => {
                    let tbl = resolve_seg_off(is_rm, use32, *es, *edx);
                    regs.ac_pending_data.set(0);
                    for i in 0..16u8 {
                        let b = unsafe { flat_read_u8(tbl + u32::from(i)) };
                        let _ = regs.vga_out(0x3C0, u16::from(i), false);
                        let _ = regs.vga_out(0x3C0, u16::from(b), false);
                    }
                    let ov = unsafe { flat_read_u8(tbl + 16) };
                    let _ = regs.vga_out(0x3C0, 0x11, false);
                    let _ = regs.vga_out(0x3C0, u16::from(ov), false);
                    let _ = regs.vga_out(0x3C0, 0x20, false);
                }
                0x03 => {
                    let blink = (*ebx & 1) != 0;
                    let cur = regs.ac.get(0x10);
                    let val = if blink { cur | 0x08 } else { cur & !0x08 };
                    vga_ac_write(regs, 0x10, val);
                }
                0x10 => {
                    let _ = regs.vga_out(0x3C8, (*ebx & 0xFF) as u16, false);
                    let _ = regs.vga_out(0x3C9, ((*edx >> 8) & 0xFF) as u16, false);
                    let _ = regs.vga_out(0x3C9, ((*ecx >> 8) & 0xFF) as u16, false);
                    let _ = regs.vga_out(0x3C9, (*ecx & 0xFF) as u16, false);
                }
                0x12 => {
                    let tbl = resolve_seg_off(is_rm, use32, *es, *edx);
                    let n = ((*ecx & 0xFFFF) as u32) * 3;
                    let _ = regs.vga_out(0x3C8, (*ebx & 0xFF) as u16, false);
                    for i in 0..n {
                        let b = unsafe { flat_read_u8(tbl + i) };
                        let _ = regs.vga_out(0x3C9, u16::from(b), false);
                    }
                }
                0x15 => {
                    let _ = regs.vga_out(0x3C7, (*ebx & 0xFF) as u16, false);
                    let r = u32::from(regs.vga_in(0x3C9).unwrap_or(0));
                    let g = u32::from(regs.vga_in(0x3C9).unwrap_or(0));
                    let b = u32::from(regs.vga_in(0x3C9).unwrap_or(0));
                    *edx = (*edx & !0xFF00) | (r << 8);
                    *ecx = (*ecx & !0xFFFF) | (g << 8) | b;
                }
                0x17 => {
                    let tbl = resolve_seg_off(is_rm, use32, *es, *edx);
                    let n = ((*ecx & 0xFFFF) as u32) * 3;
                    let _ = regs.vga_out(0x3C7, (*ebx & 0xFF) as u16, false);
                    for i in 0..n {
                        let v = regs.vga_in(0x3C9).unwrap_or(0);
                        unsafe { flat_write_u8(tbl + i, v) };
                    }
                }
                _ => {}
            }
        }
        0x11 => font_service(regs, planes, is_rm, use32, eax, ebx, ecx, edx, ebp, es),
        0x12 => {
            if (*ebx & 0xFF) == 0x10 {
                *ebx = (*ebx & !0xFFFF) | 0x0003;
                *ecx = (*ecx & !0xFFFF) | 0x0009;
            }
        }
        0x1A => {
            if (ax & 0xFF) == 0 {
                *eax = (*eax & !0xFF) | 0x1A;
                *ebx = (*ebx & !0xFFFF) | 0x0008;
            }
        }
        0x1B => state_info(is_rm, use32, eax, *ebx, edi, *es),
        _ => {}
    }
    true
}
