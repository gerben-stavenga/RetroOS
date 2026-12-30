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
    LOW_MEM_SEL, ROM_FONT_8X8_OFF, ROM_FONT_8X14_OFF, ROM_FONT_8X16_OFF, ROM_SEL, SVGA_LFB_BASE,
    SVGA_LFB_MAX_BYTES, VBE_MODE_LIST_CAPACITY, VGA_USER_REGS_BASE, VGA_USER_VRAM_BASE,
};

use crate::burst::{apply_vga_aperture, install_vga_aperture};
use crate::irq::dos_data;
use crate::{
    SYS_MMAP, SYS_MMAP_PHYS, flat_read_u8, flat_read_u16, flat_write_u8, flat_write_u16,
    flat_write_u32, ldt_read_sel, os_syscall5,
};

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
const BDA_VGA_FLAGS: u32 = BDA_BASE + 0x89;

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
fn is_emulated_vga() -> bool {
    unsafe { core::ptr::read_volatile(&crate::irq::dos_runtime().native_vga) == 0 }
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
fn hw_outb(port: u16, val: u8) {
    unsafe {
        core::arch::asm!("out dx, al", in("dx") port, in("al") val, options(nomem, nostack, preserves_flags));
    }
}

#[inline]
fn hw_inb(port: u16) -> u8 {
    let val: u8;
    unsafe {
        core::arch::asm!("in al, dx", in("dx") port, out("al") val, options(nomem, nostack, preserves_flags));
    }
    val
}

#[inline]
fn vga_outb(regs: &planar::Registers, port: u16, val: u8) {
    if is_emulated_vga() {
        let _ = vga_out_logged(regs, port, u16::from(val), false, None);
    } else {
        hw_outb(port, val);
    }
}

#[inline]
fn vga_inb(regs: &planar::Registers, port: u16) -> u8 {
    if is_emulated_vga() {
        regs.vga_in(port).unwrap_or(0)
    } else {
        hw_inb(port)
    }
}

#[inline]
fn trapped_window(regs: &planar::Registers) -> Option<(u32, u32)> {
    if !is_emulated_vga() {
        return None;
    }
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

pub(crate) fn mouse_read_text_attr(addr: u32) -> u8 {
    let regs = vga_regs();
    let planes = vga_planes();
    (video_read_u16(regs, planes, addr) >> 8) as u8
}

pub(crate) fn mouse_write_text_attr(addr: u32, attr: u8) {
    let regs = vga_regs();
    let planes = vga_planes();
    video_write_u8(regs, planes, addr, attr);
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
    if is_emulated_vga() {
        regs.crtc_index.set(index);
        regs.crtc.set(usize::from(index), value);
        if index < 25 {
            record_vga_event(crate::burst::dos_chipset_now_ns(), VgaRegChange::Crtc { idx: index, val: value });
        }
    } else {
        hw_outb(0x3D4, index);
        hw_outb(0x3D5, value);
    }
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

pub(crate) fn sync_bda_cursor_from_crtc() {
    let cursor_off = if is_emulated_vga() {
        let regs = vga_regs();
        if regs.enabled.get() == 0 || regs.display() != planar::Display::Vga {
            0
        } else {
            let start = (u16::from(regs.crtc.get(0x0C)) << 8) | u16::from(regs.crtc.get(0x0D));
            let pos = (u16::from(regs.crtc.get(0x0E)) << 8) | u16::from(regs.crtc.get(0x0F));
            pos.saturating_sub(start)
        }
    } else {
        // Native VGA passthrough: hardware CRTC ports 0x3D4/0x3D5 are unmasked in IOPB.
        let (hi, lo): (u8, u8);
        unsafe {
            core::arch::asm!(
                "out dx, al",
                in("dx") 0x3D4u16,
                in("al") 0x0Eu8,
                options(nomem, nostack, preserves_flags),
            );
            core::arch::asm!(
                "in al, dx",
                in("dx") 0x3D5u16,
                out("al") hi,
                options(nomem, nostack, preserves_flags),
            );
            core::arch::asm!(
                "out dx, al",
                in("dx") 0x3D4u16,
                in("al") 0x0Fu8,
                options(nomem, nostack, preserves_flags),
            );
            core::arch::asm!(
                "in al, dx",
                in("dx") 0x3D5u16,
                out("al") lo,
                options(nomem, nostack, preserves_flags),
            );
        }
        (u16::from(hi) << 8) | u16::from(lo)
    };
    let cols = unsafe { flat_read_u16(BDA_COLUMNS) }.max(1);
    let max_row = u16::from(unsafe { flat_read_u8(BDA_ROWS_MINUS1) });
    let col = (cursor_off % cols) as u8;
    let row = (cursor_off / cols).min(max_row) as u8;
    unsafe { flat_write_u16(BDA_CURSOR_POS, (u16::from(row) << 8) | u16::from(col)) };
}

pub(crate) fn teletype_emulated(ch: u8, fg: u8) -> bool {
    if is_emulated_vga() && vga_regs().enabled.get() == 0 {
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
    let was_vbe = regs.display() != planar::Display::Vga;
    if was_vbe {
        regs.set_display(planar::Display::Vga);
    }
    let old_ap = if was_vbe {
        planar::CpuAperture::Direct {
            range: planar::ApertureRange { start_page: 0xA0, end_page: 0xB0 },
            pages: 16,
        }
    } else {
        regs.cpu_aperture()
    };
    let old_layout = regs.layout();
    let seq = regs.vram_seq.get().wrapping_add(1);
    regs.vram_seq.set(seq);
    core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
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
        crate::burst::transition_vram_fast(planes, old_layout, new_layout);
    }
    core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
    regs.vram_seq.set(seq.wrapping_add(1));
    let load_default_pal = (unsafe { flat_read_u8(BDA_VGA_FLAGS) } & 0x08) == 0;
    if load_default_pal {
        if matches!(mode, 0x0D..=0x12) {
            regs.dac.write(if matches!(mode, 0x0D | 0x0E) {
                planar::ega_200line_dac()
            } else {
                planar::ega_dac()
            });
        } else {
            regs.dac.write(if matches!(mode, 0..=3 | 7) {
                planar::ega_dac()
            } else {
                planar::fallback_palette()
            });
        }
    }
    regs.dac_mask.set(0xFF);
    regs.set_dac_width(6);
    regs.ac_pending_data.set(0);
    if matches!(mode, 0..=3 | 7) {
        regs.ac.write_range(0, &planar::VGA_TEXT_AC_PALETTE);
        regs.ac.set(0x10, 0x0C);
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
    } else if was_vbe {
        // Leaving VBE for a mode whose aperture is also 0xA0000..0xB0000 (e.g.
        // 640x480 VBE 101h -> Mode 13h): 0xA0000 may still be aliased to a
        // non-zero VBE bank, so always re-alias it onto VGA_USER_VRAM_BASE.
        install_vga_aperture(new_ap);
    }
    regs.ac_index.set(0x20);
    regs.ac_pending_data.set(0);
    regs.refresh_trap_mode();
    sync_shadow_regs(crate::burst::dos_chipset_now_ns());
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
    if is_emulated_vga() {
        regs.ac_pending_data.set(0);
    } else {
        let _ = hw_inb(0x3DA);
    }
    vga_outb(regs, 0x3C0, idx);
    vga_outb(regs, 0x3C0, val);
    vga_outb(regs, 0x3C0, 0x20);
}

fn vga_ac_read(regs: &planar::Registers, idx: u8) -> u8 {
    if is_emulated_vga() {
        regs.ac.get(usize::from(idx))
    } else {
        let _ = hw_inb(0x3DA);
        hw_outb(0x3C0, idx);
        let old = hw_inb(0x3C1);
        let _ = hw_inb(0x3DA);
        hw_outb(0x3C0, 0x20);
        old
    }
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
                let old = vga_ac_read(regs, idx);
                vga_ac_write(regs, idx, (old & !0x10) | (value & 0x10));
            }
        }
        1 => {
            for idx in 1..4u8 {
                let old = vga_ac_read(regs, idx);
                vga_ac_write(regs, idx, (old & !1) | (value & 1));
            }
        }
        _ => {}
    }
}

fn translate_rm_low_pointer(seg: u16, off: u16) -> (u16, u16) {
    let linear = (u32::from(seg) << 4) + u32::from(off);
    if (0xF0000..0x100000).contains(&linear) {
        (ROM_SEL, (linear - 0xF0000) as u16)
    } else if linear < 0x10000 {
        (LOW_MEM_SEL, linear as u16)
    } else {
        (seg, off)
    }
}

fn font_service(
    regs: &planar::Registers,
    planes: planar::Memory<'_>,
    is_rm: bool,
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
            let src = resolve_seg_off(is_rm, false, *es, *ebp);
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
            let val = (*ebx & 0xFF) as u8;
            regs.seq.set(3, val);
            record_vga_event(crate::burst::dos_chipset_now_ns(), VgaRegChange::Seq { idx: 3, val });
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
        sync_shadow_regs(crate::burst::dos_chipset_now_ns());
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

fn state_info(is_rm: bool, eax: &mut u32, ebx: u32, edi: u32, es: u16) {
    if (ebx & 0xFFFF) != 0 {
        return;
    }
    let lin = resolve_seg_off(is_rm, false, es, edi);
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
    edi: &mut u32,
    ebp: &mut u32,
    es: &mut u16,
) -> bool {
    let ax = (*eax & 0xFFFF) as u16;
    let ah = (ax >> 8) as u8;
    if ah == 0x4F {
        return handle_vbe(is_rm, use32, eax, ebx, ecx, edx, edi, es);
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

            if is_emulated_vga() {
                set_emulated_mode(regs, planes, mode, clear);
                let _ = vga_port_write_full_logged(
                    regs,
                    0x3D8,
                    u16::from(mode_ctl),
                    false,
                    None,
                );
                let _ = vga_port_write_full_logged(
                    regs,
                    0x3D9,
                    u16::from(palette),
                    false,
                    None,
                );
                if clear {
                    bios_clear_framebuffer(regs, planes, mode);
                }
            } else {
                regs.set_display(planar::Display::Vga);
                let _ = os_syscall5(
                    dos_abi::SYS_DISPLAY,
                    dos_abi::DISPLAY_SET_MODE,
                    u32::from(ax & 0xFF),
                    0,
                    0,
                    0,
                );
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
            let _ = vga_port_write_full_logged(
                regs,
                0x3D9,
                u16::from(new),
                false,
                None,
            );
            set_cga_compat_palette(regs, bh, bl);
        }
        0x0C => {
            // Write graphics pixel: AL = color (bit 7 = XOR in CGA/EGA/VGA planar),
            // CX = x, DX = y.
            let x = *ecx & 0xFFFF;
            let y = *edx & 0xFFFF;
            let al = (ax & 0xFF) as u8;
            let xor = (al & 0x80) != 0;
            let mode = bda_video_mode();
            match mode {
                0x04 | 0x05 if x < 320 && y < 200 => {
                    let color = al & 0x03;
                    let off = 0xB8000 + (y & 1) * 0x2000 + (y >> 1) * 80 + (x >> 2);
                    let shift = 6 - (x & 3) * 2;
                    let old = video_read_u8(regs, planes, off);
                    let next = if xor {
                        old ^ (color << shift)
                    } else {
                        (old & !(0x03 << shift)) | (color << shift)
                    };
                    video_write_u8(regs, planes, off, next);
                }
                0x06 if x < 640 && y < 200 => {
                    let off = 0xB8000 + (y & 1) * 0x2000 + (y >> 1) * 80 + (x >> 3);
                    let bit = 0x80u8 >> (x & 7);
                    let old = video_read_u8(regs, planes, off);
                    let next = if xor {
                        if al & 1 != 0 { old ^ bit } else { old }
                    } else if al & 1 != 0 {
                        old | bit
                    } else {
                        old & !bit
                    };
                    video_write_u8(regs, planes, off, next);
                }
                0x13 if x < 320 && y < 200 => {
                    let off = 0xA0000 + y * 320 + x;
                    let next = if xor { video_read_u8(regs, planes, off) ^ (al & 0x7F) } else { al };
                    video_write_u8(regs, planes, off, next);
                }
                0x0D | 0x0E | 0x10 | 0x12 => {
                    let (w, h) = match mode {
                        0x0D => (320u32, 200u32),
                        0x0E => (640, 200),
                        0x10 => (640, 350),
                        _ => (640, 480),
                    };
                    if x < w && y < h {
                        let page = ((*ebx >> 8) & 0xFF) as u32;
                        let page_size = u32::from(unsafe { flat_read_u16(0x044C) });
                        let stride = w >> 3;
                        let off = page * page_size + y * stride + (x >> 3);
                        let bit = 0x80u8 >> (x & 7);
                        let color = al & 0x0F;
                        for plane in 0..4usize {
                            let idx = ((off as usize) & 0xFFFF) * 4 + plane;
                            let old = planes.get(idx).unwrap_or(0);
                            let set = (color & (1 << plane)) != 0;
                            let next = if xor {
                                if set { old ^ bit } else { old }
                            } else if set {
                                old | bit
                            } else {
                                old & !bit
                            };
                            planes.put(idx, next);
                        }
                    }
                }
                _ => {}
            }
        }
        0x0D => {
            // Read graphics pixel: CX = x, DX = y -> AL = color.
            let x = *ecx & 0xFFFF;
            let y = *edx & 0xFFFF;
            let mode = bda_video_mode();
            let color = match mode {
                0x04 | 0x05 if x < 320 && y < 200 => {
                    let off = 0xB8000 + (y & 1) * 0x2000 + (y >> 1) * 80 + (x >> 2);
                    let shift = 6 - (x & 3) * 2;
                    (video_read_u8(regs, planes, off) >> shift) & 0x03
                }
                0x06 if x < 640 && y < 200 => {
                    let off = 0xB8000 + (y & 1) * 0x2000 + (y >> 1) * 80 + (x >> 3);
                    let bit = 0x80u8 >> (x & 7);
                    u8::from((video_read_u8(regs, planes, off) & bit) != 0)
                }
                0x13 if x < 320 && y < 200 => video_read_u8(regs, planes, 0xA0000 + y * 320 + x),
                0x0D | 0x0E | 0x10 | 0x12 => {
                    let (w, h) = match mode {
                        0x0D => (320u32, 200u32),
                        0x0E => (640, 200),
                        0x10 => (640, 350),
                        _ => (640, 480),
                    };
                    if x < w && y < h {
                        let page = ((*ebx >> 8) & 0xFF) as u32;
                        let page_size = u32::from(unsafe { flat_read_u16(0x044C) });
                        let stride = w >> 3;
                        let off = page * page_size + y * stride + (x >> 3);
                        let bit = 0x80u8 >> (x & 7);
                        let mut c = 0u8;
                        for plane in 0..4usize {
                            if (planes.get(((off as usize) & 0xFFFF) * 4 + plane).unwrap_or(0) & bit) != 0 {
                                c |= 1 << plane;
                            }
                        }
                        c
                    } else {
                        0
                    }
                }
                _ => 0,
            };
            *eax = (*eax & !0xFF) | u32::from(color);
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
                    let tbl = resolve_seg_off(is_rm, false, *es, *edx);
                    if is_emulated_vga() {
                        regs.ac_pending_data.set(0);
                    } else {
                        let _ = hw_inb(0x3DA);
                    }
                    for i in 0..16u8 {
                        let b = unsafe { flat_read_u8(tbl + u32::from(i)) };
                        vga_outb(regs, 0x3C0, i);
                        vga_outb(regs, 0x3C0, b);
                    }
                    let ov = unsafe { flat_read_u8(tbl + 16) };
                    vga_outb(regs, 0x3C0, 0x11);
                    vga_outb(regs, 0x3C0, ov);
                    vga_outb(regs, 0x3C0, 0x20);
                }
                0x03 => {
                    let blink = (*ebx & 1) != 0;
                    let cur = vga_ac_read(regs, 0x10);
                    let val = if blink { cur | 0x08 } else { cur & !0x08 };
                    vga_ac_write(regs, 0x10, val);
                }
                0x10 => {
                    vga_outb(regs, 0x3C8, (*ebx & 0xFF) as u8);
                    vga_outb(regs, 0x3C9, ((*edx >> 8) & 0xFF) as u8);
                    vga_outb(regs, 0x3C9, ((*ecx >> 8) & 0xFF) as u8);
                    vga_outb(regs, 0x3C9, (*ecx & 0xFF) as u8);
                }
                0x12 => {
                    let tbl = resolve_seg_off(is_rm, false, *es, *edx);
                    let n = ((*ecx & 0xFFFF) as u32) * 3;
                    vga_outb(regs, 0x3C8, (*ebx & 0xFF) as u8);
                    for i in 0..n {
                        let b = unsafe { flat_read_u8(tbl + i) };
                        vga_outb(regs, 0x3C9, b);
                    }
                }
                0x15 => {
                    vga_outb(regs, 0x3C7, (*ebx & 0xFF) as u8);
                    let r = u32::from(vga_inb(regs, 0x3C9));
                    let g = u32::from(vga_inb(regs, 0x3C9));
                    let b = u32::from(vga_inb(regs, 0x3C9));
                    *edx = (*edx & !0xFF00) | (r << 8);
                    *ecx = (*ecx & !0xFFFF) | (g << 8) | b;
                }
                0x17 => {
                    let tbl = resolve_seg_off(is_rm, false, *es, *edx);
                    let n = ((*ecx & 0xFFFF) as u32) * 3;
                    vga_outb(regs, 0x3C7, (*ebx & 0xFF) as u8);
                    for i in 0..n {
                        let v = vga_inb(regs, 0x3C9);
                        unsafe { flat_write_u8(tbl + i, v) };
                    }
                }
                _ => {}
            }
        }
        0x11 => font_service(regs, planes, is_rm, eax, ebx, ecx, edx, ebp, es),
        0x12 => {
            match (*ebx & 0xFF) as u8 {
                0x10 => {
                    *ebx = (*ebx & !0xFFFF) | 0x0003;
                    *ecx = (*ecx & !0xFFFF) | 0x0009;
                }
                0x31 => {
                    let al = (ax & 0xFF) as u8;
                    if al <= 1 {
                        let flags = unsafe { flat_read_u8(BDA_VGA_FLAGS) };
                        let next = if al == 1 { flags | 0x08 } else { flags & !0x08 };
                        unsafe { flat_write_u8(BDA_VGA_FLAGS, next) };
                        *eax = (*eax & !0xFF) | 0x12;
                    }
                }
                0x36 => {
                    let al = (ax & 0xFF) as u8;
                    if al <= 1 {
                        let s1 = regs.seq.get(1);
                        let next = if al == 1 { s1 | 0x20 } else { s1 & !0x20 };
                        regs.seq.set(1, next);
                        record_vga_event(
                            crate::burst::dos_chipset_now_ns(),
                            VgaRegChange::Seq { idx: 1, val: next },
                        );
                        *eax = (*eax & !0xFF) | 0x12;
                    }
                }
                _ => {}
            }
        }
        0x1A => {
            if (ax & 0xFF) == 0 {
                *eax = (*eax & !0xFF) | 0x1A;
                *ebx = (*ebx & !0xFFFF) | 0x0008;
            }
        }
        0x1B => state_info(is_rm, eax, *ebx, *edi, *es),
        _ => {}
    }
    true
}

// ============================================================================
// Ring-3 VESA VBE (INT 10h AH=4Fh)
// ============================================================================

const PM_DISPLAY_START: u32 = 0x5256_4F07;
const VBE_MODES: &[(u16, u16, u16, u8)] = &[
    (0x100, 640, 400, 8),
    (0x101, 640, 480, 8),
    (0x103, 800, 600, 8),
    (0x105, 1024, 768, 8),
    (0x107, 1280, 1024, 8),
    (0x10D, 320, 200, 15),
    (0x10E, 320, 200, 16),
    (0x10F, 320, 200, 24),
    (0x110, 640, 480, 15),
    (0x111, 640, 480, 16),
    (0x112, 640, 480, 24),
    (0x113, 800, 600, 15),
    (0x114, 800, 600, 16),
    (0x115, 800, 600, 24),
    (0x116, 1024, 768, 15),
    (0x117, 1024, 768, 16),
    (0x118, 1024, 768, 24),
    (0x119, 1280, 1024, 15),
    (0x11A, 1280, 1024, 16),
    (0x11B, 1280, 1024, 24),
    (0x11C, 1600, 1200, 8),
    (0x11D, 1600, 1200, 15),
    (0x11E, 1600, 1200, 16),
    (0x11F, 1600, 1200, 24),
    (0x140, 320, 200, 32),
    (0x141, 640, 400, 32),
    (0x142, 640, 480, 32),
    (0x143, 800, 600, 32),
    (0x144, 1024, 768, 32),
    (0x145, 1280, 1024, 32),
    (0x146, 320, 200, 8),
    (0x147, 1600, 1200, 32),
    (0x148, 1152, 864, 8),
    (0x149, 1152, 864, 15),
    (0x14A, 1152, 864, 16),
    (0x14B, 1152, 864, 24),
    (0x14C, 1152, 864, 32),
    (0x14D, 320, 240, 8),
    (0x175, 1280, 768, 16),
    (0x176, 1280, 768, 24),
    (0x177, 1280, 768, 32),
    (0x178, 1280, 800, 16),
    (0x179, 1280, 800, 24),
    (0x17A, 1280, 800, 32),
    (0x17B, 1280, 960, 16),
    (0x17C, 1280, 960, 24),
    (0x17D, 1280, 960, 32),
    (0x17E, 1440, 900, 16),
    (0x17F, 1440, 900, 24),
    (0x180, 1440, 900, 32),
    (0x181, 1400, 1050, 16),
    (0x182, 1400, 1050, 24),
    (0x183, 1400, 1050, 32),
    (0x184, 1680, 1050, 16),
    (0x185, 1680, 1050, 24),
    (0x186, 1680, 1050, 32),
    (0x187, 1920, 1200, 16),
    (0x188, 1920, 1200, 24),
    (0x189, 1920, 1200, 32),
    (0x18A, 2560, 1600, 16),
    (0x18B, 2560, 1600, 24),
    (0x18C, 2560, 1600, 32),
    (0x18D, 1280, 720, 16),
    (0x18E, 1280, 720, 24),
    (0x18F, 1280, 720, 32),
    (0x190, 1920, 1080, 16),
    (0x191, 1920, 1080, 24),
    (0x192, 1920, 1080, 32),
    (0x193, 1600, 900, 16),
    (0x194, 1600, 900, 24),
    (0x195, 1600, 900, 32),
    (0x196, 2560, 1440, 16),
    (0x197, 2560, 1440, 24),
    (0x198, 2560, 1440, 32),
    (0x199, 3840, 2160, 16),
    (0x19A, 3840, 2160, 32),
    (0x19B, 4096, 2160, 16),
    (0x19C, 4096, 2160, 32),
    (0x19D, 5120, 2160, 16),
    (0x19E, 5120, 2160, 32),
];

struct VbeModeSpec {
    width: u16,
    height: u16,
    bpp: u8,
    pitch: u16,
    image_pages: u8,
    framebuffer_bytes: u32,
}

fn find_vbe_mode(number: u16) -> Option<VbeModeSpec> {
    let &(_, width, height, bpp) = VBE_MODES.iter().find(|&&(n, ..)| n == number)?;
    let d = dos_data();
    let (max_w, max_h) = (d.fb_max_width, d.fb_max_height);
    if max_w != 0 && max_h != 0 && (width > max_w || height > max_h) {
        return None;
    }
    let vram_max = d.vram_max_bytes as usize;
    let pitch = width * u16::from(bpp.div_ceil(8));
    let image_bytes = usize::from(pitch) * usize::from(height);
    if image_bytes == 0 || image_bytes > vram_max {
        return None;
    }
    let image_count = (vram_max / image_bytes).clamp(1, 256);
    Some(VbeModeSpec {
        width,
        height,
        bpp,
        pitch,
        image_pages: (image_count - 1) as u8,
        framebuffer_bytes: (image_count * image_bytes) as u32,
    })
}

/// Ask the kernel display driver to program the physical display.
fn display_call(op: u32, a: u32, b: u32, c: u32) -> i32 {
    os_syscall5(dos_abi::SYS_DISPLAY, op, a, b, c, 0)
}

/// The native display's mode catalogue, fetched in chunks over `IPC_VA`.
fn native_vbe_modes() -> &'static [dos_abi::VbeModeDesc] {
    let data = dos_data();
    let cap = data.native_vbe_modes.len();
    let desc_size = core::mem::size_of::<dos_abi::VbeModeDesc>();
    let ipc = crate::ipc_ptr() as *const u8;
    let mut total = 0usize;
    while total < cap {
        let rc = display_call(dos_abi::DISPLAY_QUERY_MODES, total as u32, 0, 0);
        if rc <= 0 {
            break;
        }
        let got = (rc as usize).min(cap - total).min(arch_abi::PAGE_SIZE / desc_size);
        for i in 0..got {
            let mut bytes = [0u8; core::mem::size_of::<dos_abi::VbeModeDesc>()];
            unsafe {
                core::ptr::copy_nonoverlapping(ipc.add(i * desc_size), bytes.as_mut_ptr(), desc_size);
            }
            data.native_vbe_modes[total + i] = dos_abi::VbeModeDesc::from_bytes(bytes);
        }
        total += got;
        if got < arch_abi::PAGE_SIZE / desc_size {
            break;
        }
    }
    data.native_vbe_count = total as u32;
    &data.native_vbe_modes[..total]
}

/// A mode of the emulated SVGA: every mode is both banked and linear.
fn emulated_vbe_desc(number: u16) -> Option<dos_abi::VbeModeDesc> {
    let m = find_vbe_mode(number)?;
    let direct = m.bpp > 8;
    let masks: [u8; 8] = match m.bpp {
        15 => [5, 10, 5, 5, 5, 0, 1, 15],
        16 => [5, 11, 6, 5, 5, 0, 0, 16],
        24 => [8, 16, 8, 8, 8, 0, 0, 24],
        8 => [0; 8],
        _ => [8, 16, 8, 8, 8, 0, 8, 24],
    };
    Some(dos_abi::VbeModeDesc {
        number,
        width: m.width,
        height: m.height,
        banked_pitch: m.pitch,
        linear_pitch: m.pitch,
        bpp: m.bpp,
        flags: dos_abi::VBE_MODE_LINEAR | dos_abi::VBE_MODE_BANKED
            | if direct { dos_abi::VBE_MODE_DIRECT } else { 0 },
        banked_pages: m.image_pages,
        linear_pages: m.image_pages,
        masks,
        _pad: [0; 2],
        framebuffer_bytes: m.framebuffer_bytes,
    })
}

fn vbe_mode_desc(number: u16) -> Option<dos_abi::VbeModeDesc> {
    if is_emulated_vga() {
        emulated_vbe_desc(number)
    } else {
        native_vbe_modes().iter().copied().find(|mode| mode.number == number)
    }
}

/// VBE 4F01h mode information for `m` into the 256-byte block at `lin`.
fn write_mode_info(lin: u32, m: &dos_abi::VbeModeDesc) {
    let linear = m.flags & dos_abi::VBE_MODE_LINEAR != 0;
    let banked = m.flags & dos_abi::VBE_MODE_BANKED != 0;
    let direct = m.flags & dos_abi::VBE_MODE_DIRECT != 0;
    unsafe {
        core::ptr::write_bytes(lin as *mut u8, 0, 256);
        // Supported | colour | graphics, plus LFB only when there is one.
        flat_write_u16(lin, 0x003B | if linear { 0x0080 } else { 0 });
        flat_write_u8(lin + 0x02, if banked { 0x07 } else { 0 });
        flat_write_u16(lin + 0x04, if banked { 64 } else { 0 });
        flat_write_u16(lin + 0x06, if banked { 64 } else { 0 });
        flat_write_u16(lin + 0x08, if banked { 0xA000 } else { 0 });
        flat_write_u32(lin + 0x0C, if banked { dos_data().vbe_window_ptr } else { 0 });
        flat_write_u16(lin + 0x10, m.banked_pitch);
        flat_write_u16(lin + 0x12, m.width);
        flat_write_u16(lin + 0x14, m.height);
        flat_write_u8(lin + 0x16, 8);
        flat_write_u8(lin + 0x17, 16);
        flat_write_u8(lin + 0x18, 1);
        flat_write_u8(lin + 0x19, m.bpp);
        flat_write_u8(lin + 0x1A, 1);
        flat_write_u8(lin + 0x1B, if direct { 6 } else { 4 });
        flat_write_u8(lin + 0x1C, if banked { 64 } else { 0 });
        flat_write_u8(lin + 0x1D, m.banked_pages);
        flat_write_u8(lin + 0x1E, 1);
        if direct {
            for i in 0..4u32 {
                let (size, pos) = (m.masks[i as usize * 2], m.masks[i as usize * 2 + 1]);
                flat_write_u8(lin + 0x1F + i * 2, size);
                flat_write_u8(lin + 0x20 + i * 2, pos);
                flat_write_u8(lin + 0x36 + i * 2, size);
                flat_write_u8(lin + 0x37 + i * 2, pos);
            }
            flat_write_u8(lin + 0x27, 1);
        }
        flat_write_u32(lin + 0x28, if linear { SVGA_LFB_BASE } else { 0 });
        flat_write_u16(lin + 0x32, m.linear_pitch);
        flat_write_u8(lin + 0x35, m.linear_pages);
    }
}

/// Enter VBE mode `m` in the register file: geometry, packed pitch and the
/// standard 6-bit palette the BIOS loads on a mode set.
fn enter_vbe_mode(regs: &planar::Registers, m: &dos_abi::VbeModeDesc, linear: bool) {
    regs.set_display(planar::Display::SvgaVbe { mode: planar::VbeMode {
        number: m.number,
        width: m.width,
        height: m.height,
        bpp: m.bpp,
        linear,
        framebuffer_bytes: m.framebuffer_bytes,
    } });
    regs.svga.logical_pitch.set(if linear { m.linear_pitch } else { m.banked_pitch });
    let mut pal6 = [0u8; 768];
    planar::fill_fallback_palette(&mut pal6);
    regs.dac.write(pal6);
}

fn svga_alias_bank(bank: u16, fb_bytes: u32) {
    let offset = u32::from(bank) * 0x10000;
    if offset >= fb_bytes {
        return;
    }
    let avail = (fb_bytes - offset).min(0x10000);
    let len = (avail + 0xFFF) & !0xFFF;
    let _ = os_syscall5(SYS_MMAP_PHYS, SVGA_LFB_BASE + offset, len, 0xA0000, len >> 12, 0xA0000);
}

fn pm_display_coordinates(dwords: u32, pitch: u16, bpp: u8) -> Option<(u16, u16)> {
    let bytes = dwords.checked_mul(4)?;
    let step = u32::from(bpp.div_ceil(8));
    if pitch == 0 || step == 0 {
        return None;
    }
    let rem = bytes % u32::from(pitch);
    if !rem.is_multiple_of(step) {
        return None;
    }
    Some((u16::try_from(rem / step).ok()?, u16::try_from(bytes / u32::from(pitch)).ok()?))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn handle_vbe(
    is_rm: bool,
    use32: bool,
    eax: &mut u32,
    ebx: &mut u32,
    ecx: &mut u32,
    edx: &mut u32,
    edi: &mut u32,
    es: &mut u16,
) -> bool {
    let regs = vga_regs();
    let native = !is_emulated_vga();
    let al = (*eax & 0xFF) as u8;
    let ok = match al {
        0x00 => {
            let lin = resolve_seg_off(is_rm, use32, *es, *edi);
            let list = dos_data().vbe_mode_list;
            let mut p = list;
            let mut count = 0usize;
            let mut memory = dos_data().vram_max_bytes;
            let mut add = |number: u16| unsafe {
                if count < VBE_MODE_LIST_CAPACITY - 1 {
                    flat_write_u16(p, number);
                    p += 2;
                    count += 1;
                }
            };
            if native {
                memory = 0;
                for mode in native_vbe_modes() {
                    add(mode.number);
                    memory = memory.max(mode.framebuffer_bytes);
                }
            } else {
                for &(num, ..) in VBE_MODES {
                    if find_vbe_mode(num).is_some() {
                        add(num);
                    }
                }
            }
            unsafe {
                flat_write_u16(p, 0xFFFF);
                core::ptr::write_bytes(lin as *mut u8, 0, 256);
                flat_write_u8(lin, b'V');
                flat_write_u8(lin + 1, b'E');
                flat_write_u8(lin + 2, b'S');
                flat_write_u8(lin + 3, b'A');
                flat_write_u16(lin + 0x04, 0x0200);
                // Bit 0: the DAC switches between 6- and 8-bit components.
                flat_write_u32(lin + 0x0A, 1);
                flat_write_u32(lin + 0x0E, list);
                flat_write_u16(lin + 0x12, memory.div_ceil(0x10000).max(1) as u16);
            }
            true
        }
        0x01 => match vbe_mode_desc((*ecx & 0x3FFF) as u16) {
            Some(m) => {
                write_mode_info(resolve_seg_off(is_rm, use32, *es, *edi), &m);
                true
            }
            None => false,
        },
        0x02 => {
            let req = (*ebx & 0xFFFF) as u16;
            let want = req & 0x3FFF;
            let linear = (req & 0x4000) != 0;
            if native {
                // A legacy number through 4F02h is a plain BIOS mode set.
                let mode = if want > 0xFF {
                    vbe_mode_desc(want).filter(|m| {
                        m.flags & if linear { dos_abi::VBE_MODE_LINEAR } else { dos_abi::VBE_MODE_BANKED } != 0
                    })
                } else {
                    None
                };
                if want > 0xFF && mode.is_none() {
                    false
                } else if display_call(dos_abi::DISPLAY_SET_MODE, u32::from(req), 0, 0) != 0 {
                    false
                } else {
                    match mode {
                        Some(m) => enter_vbe_mode(regs, &m, linear),
                        None => regs.set_display(planar::Display::Vga),
                    }
                    true
                }
            } else if let Some(m) = emulated_vbe_desc(want) {
                enter_vbe_mode(regs, &m, linear);
                regs.refresh_trap_mode();
                if (req & 0x8000) == 0 {
                    let fb_len = (m.framebuffer_bytes as usize).min(dos_data().vram_max_bytes as usize);
                    unsafe { core::ptr::write_bytes(SVGA_LFB_BASE as *mut u8, 0, fb_len) };
                }
                svga_alias_bank(0, m.framebuffer_bytes);
                true
            } else {
                false
            }
        }
        0x03 => {
            let cur = regs.vbe_mode().map_or(0, |mode| mode.value());
            *ebx = (*ebx & !0xFFFF) | u32::from(cur);
            true
        }
        0x05 => {
            let set = (((*ebx >> 8) & 0xFF) == 0).then_some((*edx & 0xFFFF) as u16);
            let programmed = match set {
                Some(bank) if native => regs.vbe_window(None).is_some()
                    && display_call(dos_abi::DISPLAY_SET_WINDOW, u32::from(bank), 0, 0) == 0,
                _ => true,
            };
            match regs.vbe_window(set).filter(|_| programmed) {
                Some(bank) => {
                    if set.is_some() && !native {
                        svga_alias_bank(bank, regs.vbe_mode().map_or(0, |mode| mode.framebuffer_bytes));
                    } else {
                        *edx = (*edx & !0xFFFF) | u32::from(bank);
                    }
                    true
                }
                None => false,
            }
        }
        0x06 => {
            let set = match (*ebx & 0xFF) as u8 {
                0 => Some(Some(((*ecx & 0xFFFF) as u16, false))),
                2 => Some(Some(((*ecx & 0xFFFF) as u16, true))),
                1 | 3 => Some(None),
                _ => None,
            };
            // The physical display may round the pitch; it reports the one
            // it programmed.
            let set = match set {
                Some(Some((value, in_bytes))) if native => regs.vbe_mode()
                    .and_then(|mode| mode.scan_line_pitch(value, in_bytes))
                    .map(|pitch| display_call(dos_abi::DISPLAY_SET_SCAN_LINE, u32::from(pitch), 0, 0))
                    .and_then(|pitch| u16::try_from(pitch).ok().filter(|&pitch| pitch != 0))
                    .map(|pitch| Some((pitch, true))),
                set => set,
            };
            match set.and_then(|set| regs.vbe_scan_line(set)) {
                Some(line) => {
                    *ebx = (*ebx & !0xFFFF) | u32::from(line.bytes);
                    *ecx = (*ecx & !0xFFFF) | u32::from(line.pixels);
                    *edx = (*edx & !0xFFFF) | u32::from(line.lines);
                    true
                }
                None => false,
            }
        }
        0x07 => {
            let protected_start = *eax == PM_DISPLAY_START;
            let saved = (*ecx, *edx);
            let subfn = (*ebx & 0xFF) as u8;
            let ok = if let Some(mode) = regs.vbe_mode() {
                let start = if protected_start {
                    if !matches!((*ebx & 0xFFFF) as u16, 0 | 0x80) {
                        None
                    } else {
                        let addr = ((*edx & 0xFFFF) << 16) | (*ecx & 0xFFFF);
                        pm_display_coordinates(addr, regs.svga.logical_pitch.get(), mode.bpp)
                    }
                } else {
                    Some(((*ecx & 0xFFFF) as u16, (*edx & 0xFFFF) as u16))
                };
                match (subfn, start) {
                    (0x00 | 0x80, Some((x, y))) => {
                        let fits = mode.start_offset(regs.svga.logical_pitch.get(), x, y).is_some();
                        fits && (!native || display_call(dos_abi::DISPLAY_SET_START,
                            u32::from(x), u32::from(y), u32::from(subfn == 0x80)) == 0)
                            && regs.vbe_set_display_start(x, y)
                    }
                    (0x01, Some(_)) => {
                        let (x, y) = regs.vbe_display_start();
                        *ecx = (*ecx & !0xFFFF) | u32::from(x);
                        *edx = (*edx & !0xFFFF) | u32::from(y);
                        true
                    }
                    _ => false,
                }
            } else {
                subfn == 0x01 && {
                    *ecx &= !0xFFFF;
                    *edx &= !0xFFFF;
                    true
                }
            };
            if protected_start {
                (*ecx, *edx) = saved;
            }
            ok
        }
        0x08 => {
            if !regs.vbe_mode().is_some_and(|mode| mode.bpp == 8) {
                false
            } else {
                let ok_w = match (*ebx & 0xFF) as u8 {
                    0 => {
                        regs.set_dac_width(((*ebx >> 8) & 0xFF) as u8)
                    }
                    1 => true,
                    _ => false,
                };
                if ok_w {
                    *ebx = (*ebx & !0xFF00) | (u32::from(regs.dac_bits.get()) << 8);
                }
                ok_w
            }
        }
        0x09 => {
            if !regs.vbe_mode().is_some_and(|mode| mode.bpp == 8) {
                false
            } else {
                let count = (*ecx & 0xFFFF) as usize;
                let start = (*edx & 0xFFFF) as usize;
                if start >= 256 || count > 256 - start {
                    false
                } else {
                    let tbl = resolve_seg_off(is_rm, use32, *es, *edi);
                    match (*ebx & 0xFF) as u8 {
                        0x00 | 0x80 => {
                            for i in 0..count {
                                let e = tbl + (i * 4) as u32;
                                let b = unsafe { flat_read_u8(e) };
                                let g = unsafe { flat_read_u8(e + 1) };
                                let r = unsafe { flat_read_u8(e + 2) };
                                regs.set_dac_entry((start + i) as u8, [r, g, b]);
                            }
                            !native || display_call(dos_abi::DISPLAY_LOAD_PALETTE, 0, 0, 0) == 0
                        }
                        0x01 => {
                            for i in 0..count {
                                let [r, g, b] = regs.dac_entry((start + i) as u8);
                                let entry = [b, g, r];
                                let e = tbl + (i * 4) as u32;
                                unsafe {
                                    flat_write_u8(e, entry[0]);
                                    flat_write_u8(e + 1, entry[1]);
                                    flat_write_u8(e + 2, entry[2]);
                                    flat_write_u8(e + 3, 0);
                                }
                            }
                            true
                        }
                        _ => false,
                    }
                }
            }
        }
        0x0A => {
            if (*ebx & 0xFF) != 0 {
                false
            } else {
                // Copyable 51-byte VBE 2.0 PM interface table lives read-only in
                // BIOS.ROM (0xF0000), targeting `USER_CS:(0xF0000 + pm_vbe_entry)`.
                if is_rm {
                    *es = dos_abi::ROM_SEG;
                    *edi = (*edi & !0xFFFF) | u32::from(dos_abi::ROM_PM_VBE_INTERFACE_OFF);
                } else {
                    *es = ROM_SEL;
                    *edi = u32::from(dos_abi::ROM_PM_VBE_INTERFACE_OFF);
                }
                *ecx = (*ecx & !0xFFFF) | u32::from(dos_abi::ROM_PM_VBE_INTERFACE_LEN);
                true
            }
        }
        _ => false,
    };
    *eax = (*eax & !0xFFFF) | if ok { 0x004F } else { 0x014F };
    true
}

// ============================================================================
// Ring-3 emulated VGA → UserSurface presenter
// ============================================================================

struct VgaPresenter {
    surface_mapped: bool,
    active: bool,
    shadow_synced: bool,
    vram_snapshot_ns: u64,
    fmt: vga::PixelFormat,
    pal: vga::Pal,
    palette_cache: [u8; 768],
    last_present_ns: u64,
    scanout: Option<alloc::boxed::Box<vga::scanout::Scanout>>,
    front: alloc::vec::Vec<u8>,
}

impl VgaPresenter {
    const fn new() -> Self {
        Self {
            surface_mapped: false,
            active: false,
            shadow_synced: false,
            vram_snapshot_ns: 0,
            fmt: vga::PixelFormat::NATIVE,
            pal: vga::Pal::new(),
            palette_cache: [0; 768],
            last_present_ns: 0,
            scanout: None,
            front: alloc::vec::Vec::new(),
        }
    }

    fn ensure_surface(&mut self) -> bool {
        if self.surface_mapped {
            return true;
        }
        let rc = os_syscall5(
            dos_abi::SYS_DISPLAY,
            dos_abi::DISPLAY_SURFACE_MAP,
            0,
            0,
            0,
            0,
        );
        if rc != 0 {
            return false;
        }
        let ipc = unsafe { core::slice::from_raw_parts(crate::ipc_ptr() as *const u8, 8) };
        if let Some(fmt) = vga::PixelFormat::from_rgb(
            ipc[0],
            [ipc[1], ipc[2], ipc[3], ipc[4], ipc[5], ipc[6]],
        ) {
            self.fmt = fmt;
        }
        self.surface_mapped = true;
        true
    }
}

static mut EMULATED_VGA_READY: bool = false;

/// Initialize Ring-3 emulated VGA (`VGA_USER_REGS_BASE`, `VGA_USER_VRAM_BASE`,
/// `SVGA_LFB_BASE`, and `0xA0000`/`0xB8000` aperture) on startup, or re-bind
/// the aperture onto the child's cloned VRAM pool after `fork`.
pub(crate) fn init_emulated_vga() {
    if !is_emulated_vga() {
        return;
    }
    let already_ready = unsafe { core::ptr::read_volatile(&raw const EMULATED_VGA_READY) };
    if !already_ready {
        let _ = os_syscall5(SYS_MMAP, VGA_USER_REGS_BASE, 4096, 3, u32::MAX, 0);
        let _ = os_syscall5(
            SYS_MMAP_PHYS,
            VGA_USER_VRAM_BASE,
            4 * 65536,
            VGA_USER_VRAM_BASE,
            64,
            VGA_USER_VRAM_BASE,
        );
        let _ = os_syscall5(
            SYS_MMAP_PHYS,
            SVGA_LFB_BASE,
            SVGA_LFB_MAX_BYTES,
            SVGA_LFB_BASE,
            SVGA_LFB_MAX_BYTES >> 12,
            SVGA_LFB_BASE,
        );
        let mode3 = vga::VgaState::new_mode3();
        let regs_vga = unsafe { &*(VGA_USER_REGS_BASE as *const vga::registers::Registers) };
        regs_vga.copy_from(&mode3.registers);
        let regs = vga_regs();
        let planes = vga_planes();
        let font = rom_font_slice(16);
        planes.load_font(regs.layout(), 0, 0, font, 16);
        planes.load_font(regs.layout(), 1, 0, font, 16);
        let _ = crate::os_syscall3(crate::SYS_MUNMAP, 0xA0000, 0x20000, 0);
        install_vga_aperture(regs.cpu_aperture());
        regs.refresh_trap_mode();
        for cell in 0..(80 * 25) {
            unsafe { flat_write_u16(VRAM_TEXT + (cell as u32) * 2, 0x0720) };
        }
        unsafe { core::ptr::write_volatile(&raw mut EMULATED_VGA_READY, true) };
        return;
    }
    // Forked child: re-alias 0xA0000/0xB8000 onto this process's own VRAM pool
    // and reset the presenter so it maps its own UserSurface on the first tick.
    let _ = crate::os_syscall3(crate::SYS_MUNMAP, 0xA0000, 0x20000, 0);
    let regs = vga_regs();
    if regs.vbe_mode().is_some() {
        let bank = u32::from(regs.svga.bank.get());
        let offset = bank.saturating_mul(65536);
        let _ = os_syscall5(SYS_MMAP_PHYS, SVGA_LFB_BASE + offset, 65536, 0xA0000, 16, 0xA0000);
    } else {
        install_vga_aperture(regs.cpu_aperture());
    }
    regs.refresh_trap_mode();
    let p = unsafe { &mut *core::ptr::addr_of_mut!(VGA_PRESENTER) };
    p.surface_mapped = false;
    p.last_present_ns = 0;
    p.active = false;
    p.shadow_synced = false;
    p.vram_snapshot_ns = 0;
    p.scanout = None;
    p.front.clear();
    unsafe { VGA_EVENT_LEN = 0 };
}

/// Reload the active codepage font from `ROM_FONT_*` into emulated VGA plane 2
/// after `DISPLAY_SET_CODEPAGE` maps the new custom font pages.
pub(crate) fn reload_active_font_if_emulated() {
    if !is_emulated_vga() {
        return;
    }
    let cell_h = unsafe { flat_read_u16(BDA_CELL_HEIGHT) };
    let glyph_h: u8 = match cell_h {
        8 => 8,
        14 => 14,
        _ => 16,
    };
    let font = rom_font_slice(glyph_h);
    let regs = vga_regs();
    let planes = vga_planes();
    planes.load_font(regs.layout(), 0, 0, font, usize::from(glyph_h));
    planes.load_font(regs.layout(), 1, 0, font, usize::from(glyph_h));
}

static mut VGA_PRESENTER: VgaPresenter = VgaPresenter::new();

const VGA_PRESENT_PERIOD_NS: u64 = 16_666_667;

/// Next deadline by which Ring-3 `DOS.DLL` should wake to render emulated VGA.
/// Always stays at least 500 us ahead of `now_ns` so an intentionally deferred
/// Phase 2 render never arms a 0-ns timer-trap storm while an IRQ handler runs.
pub(crate) fn next_deadline_ns(now_ns: u64) -> u64 {
    if !is_emulated_vga() || crate::voodoo::is_presenting() {
        return u64::MAX;
    }
    let p = unsafe { &*core::ptr::addr_of!(VGA_PRESENTER) };
    if p.last_present_ns == 0 {
        now_ns.saturating_add(VGA_PRESENT_PERIOD_NS)
    } else {
        p.last_present_ns.max(now_ns.saturating_add(500_000))
    }
}

/// Render scanlines `row_start..row_end` of the current emulated VGA/VBE state
/// into `DOS_SURFACE_VA`. Returns `(w, h)` on success.
fn render_rows(
    p: &mut VgaPresenter,
    state: &vga::VgaState,
    mode: vga::VgaMode,
    now_ns: u64,
    row_start: usize,
    row_end: usize,
) -> Option<(usize, usize)> {
    let (w, h) = vga::dimensions(mode);
    let step = usize::from(p.fmt.bytes_per_pixel);
    let stride = w.saturating_mul(step);
    let bytes = h.saturating_mul(stride);
    let cap = dos_abi::DOS_SURFACE_PAGES * 4096;
    if bytes == 0 || bytes.saturating_add(vga::PACKED_ROW_PADDING) > cap {
        return None;
    }
    let cursor_phase = (now_ns / 250_000_000).is_multiple_of(2);
    let mem = if let Some(vbe) = state.vbe_mode() {
        let end = state
            .svga
            .display_byte_offset(&vbe)
            .checked_add(state.svga.visible_frame_bytes(&vbe))?;
        if end > dos_abi::SVGA_LFB_MAX_BYTES as usize {
            return None;
        }
        vga::memory::Memory::from_bytes(unsafe {
            core::slice::from_raw_parts(
                SVGA_LFB_BASE as usize as *const core::sync::atomic::AtomicU8,
                end,
            )
        })
    } else {
        vga::memory::Memory::from_bytes(unsafe {
            core::slice::from_raw_parts(
                VGA_USER_VRAM_BASE as usize as *const core::sync::atomic::AtomicU8,
                4 * 65536,
            )
        })
    };
    let frame = vga::scanout::legacy_frame(state, mem, mode, cursor_phase);
    if state.vbe_mode().is_some() {
        p.pal
            .sync_vbe(&frame.palette, frame.dac_mask, p.fmt, &mut p.palette_cache);
    } else {
        p.pal
            .sync(&frame.palette, frame.dac_mask, p.fmt, &mut p.palette_cache);
        p.pal.sync_planar(&frame.ac);
    }
    let dst = unsafe {
        core::slice::from_raw_parts_mut(
            dos_abi::DOS_SURFACE_VA as usize as *mut u8,
            bytes + vga::PACKED_ROW_PADDING,
        )
    };
    let end = row_end.min(h);
    for sy in row_start..end {
        vga::render_row_packed(&frame, sy, &p.pal, &mut dst[sy * stride..]);
    }
    Some((w, h))
}

/// Decoded scanout-visible legacy VGA register write recorded at the exact
/// beam timestamp without stalling the guest CPU during active display.
#[derive(Clone, Copy)]
enum VgaRegChange {
    DacByte { offset: u16, val: u8 },
    DacMask(u8),
    Crtc { idx: u8, val: u8 },
    Ac { idx: u8, val: u8 },
    AcPas(u8),
    Seq { idx: u8, val: u8 },
    Gc { idx: u8, val: u8 },
    Misc(u8),
    CgaMode(u8),
    CgaColor(u8),
}

#[derive(Clone, Copy)]
struct VgaEvent {
    ns: u64,
    change: VgaRegChange,
}

const VGA_EVENT_CAP: usize = 4096;

#[repr(C, align(4096))]
struct ShadowRegsBuf([u8; 4096]);

#[repr(C, align(4096))]
struct ShadowVramBuf([u8; 4 * 65536]);

static mut SHADOW_REGS_BUF: ShadowRegsBuf = ShadowRegsBuf([0; 4096]);
static mut SHADOW_VRAM_BUF: ShadowVramBuf = ShadowVramBuf([0; 4 * 65536]);
static mut VGA_EVENT_LOG: [VgaEvent; VGA_EVENT_CAP] = [VgaEvent {
    ns: 0,
    change: VgaRegChange::Misc(0),
}; VGA_EVENT_CAP];
static mut VGA_EVENT_LEN: usize = 0;

#[inline]
fn snapshot_vram() {
    unsafe {
        core::ptr::copy_nonoverlapping(
            VGA_USER_VRAM_BASE as usize as *const u8,
            core::ptr::addr_of_mut!(SHADOW_VRAM_BUF.0) as *mut u8,
            4 * 65536,
        );
    }
}

#[inline]
fn shadow_vga_regs() -> &'static vga::registers::Registers {
    unsafe { &*(core::ptr::addr_of!(SHADOW_REGS_BUF) as *const vga::registers::Registers) }
}

#[inline]
fn apply_vga_event(regs: &vga::registers::Registers, change: VgaRegChange) {
    match change {
        VgaRegChange::DacByte { offset, val } => regs.dac.set(usize::from(offset), val),
        VgaRegChange::DacMask(v) => regs.dac_mask.set(v),
        VgaRegChange::Crtc { idx, val } => regs.crtc.set(usize::from(idx), val),
        VgaRegChange::Ac { idx, val } => regs.ac.set(usize::from(idx), val),
        VgaRegChange::AcPas(v) => regs.ac_index.set(v),
        VgaRegChange::Seq { idx, val } => regs.seq.set(usize::from(idx), val),
        VgaRegChange::Gc { idx, val } => regs.gc.set(usize::from(idx), val),
        VgaRegChange::Misc(v) => regs.misc_output.set(v),
        VgaRegChange::CgaMode(v) => regs.cga_mode_ctl.set(v),
        VgaRegChange::CgaColor(v) => regs.cga_color_select.set(v),
    }
}

#[inline]
fn record_vga_event(now_ns: u64, change: VgaRegChange) {
    if !is_emulated_vga() || crate::voodoo::is_presenting() {
        return;
    }
    let p = unsafe { &mut *core::ptr::addr_of_mut!(VGA_PRESENTER) };
    if !p.shadow_synced {
        return;
    }
    let len = unsafe { VGA_EVENT_LEN };
    if len >= VGA_EVENT_CAP {
        snapshot_vram();
        p.vram_snapshot_ns = 0;
        replay_legacy_scanout(p, now_ns);
    }
    unsafe {
        let i = VGA_EVENT_LEN;
        VGA_EVENT_LOG[i] = VgaEvent { ns: now_ns, change };
        VGA_EVENT_LEN = i + 1;
    }
}

/// Flush any queued events up to `now_ns` and copy the live `VGA_USER_REGS_BASE`
/// into `SHADOW_REGS_BUF` (used after full BIOS mode sets).
fn sync_shadow_regs(now_ns: u64) {
    if !is_emulated_vga() || crate::voodoo::is_presenting() {
        return;
    }
    let p = unsafe { &mut *core::ptr::addr_of_mut!(VGA_PRESENTER) };
    if !p.shadow_synced {
        return;
    }
    snapshot_vram();
    p.vram_snapshot_ns = 0;
    replay_legacy_scanout(p, now_ns);
    let live_regs = unsafe { &*(VGA_USER_REGS_BASE as *const vga::registers::Registers) };
    shadow_vga_regs().copy_scanout_from(live_regs);
}

/// Record a scanout-visible register change if `port` modified one, reading
/// `dos_chipset_now_ns()` lazily only when an event is actually logged.
#[inline]
fn record_port_change(
    regs: &planar::Registers,
    port: u16,
    value: u16,
    word: bool,
    was_ac_pending: bool,
    old_ac_index: u8,
    dac_offset: usize,
    now_ns_opt: Option<u64>,
) {
    if !is_emulated_vga() || crate::voodoo::is_presenting() || regs.enabled.get() == 0 {
        return;
    }
    let change = match port {
        0x3C0 => {
            if was_ac_pending {
                let i = regs.ac_index.get() & 0x1F;
                if i < 21 {
                    Some(VgaRegChange::Ac { idx: i, val: regs.ac.get(usize::from(i)) })
                } else {
                    None
                }
            } else {
                let new_ac = regs.ac_index.get();
                ((old_ac_index ^ new_ac) & 0x20 != 0).then_some(VgaRegChange::AcPas(new_ac))
            }
        }
        0x3C2 => Some(VgaRegChange::Misc(regs.misc_output.get())),
        0x3C4 if word => {
            let i = regs.seq_index.get() & 0x1F;
            matches!(i, 0 | 1 | 3 | 4)
                .then(|| VgaRegChange::Seq { idx: i, val: regs.seq.get(usize::from(i)) })
        }
        0x3C5 => {
            let i = regs.seq_index.get() & 0x1F;
            matches!(i, 0 | 1 | 3 | 4)
                .then(|| VgaRegChange::Seq { idx: i, val: regs.seq.get(usize::from(i)) })
        }
        0x3C6 => Some(VgaRegChange::DacMask(regs.dac_mask.get())),
        0x3C8 if word => {
            let off = usize::from(value as u8) * 3;
            Some(VgaRegChange::DacByte { offset: off as u16, val: regs.dac.get(off) })
        }
        0x3C9 => Some(VgaRegChange::DacByte {
            offset: dac_offset as u16,
            val: regs.dac.get(dac_offset),
        }),
        0x3CE if word => {
            let i = regs.gc_index.get() & 0x0F;
            matches!(i, 5 | 6)
                .then(|| VgaRegChange::Gc { idx: i, val: regs.gc.get(usize::from(i)) })
        }
        0x3CF => {
            let i = regs.gc_index.get() & 0x0F;
            matches!(i, 5 | 6)
                .then(|| VgaRegChange::Gc { idx: i, val: regs.gc.get(usize::from(i)) })
        }
        0x3D4 if word => {
            let i = regs.crtc_index.get();
            (i < 25).then(|| VgaRegChange::Crtc { idx: i, val: regs.crtc.get(usize::from(i)) })
        }
        0x3D5 => {
            let i = regs.crtc_index.get();
            (i < 25).then(|| VgaRegChange::Crtc { idx: i, val: regs.crtc.get(usize::from(i)) })
        }
        0x3D8 => Some(VgaRegChange::CgaMode(regs.cga_mode_ctl.get())),
        0x3D9 => Some(VgaRegChange::CgaColor(regs.cga_color_select.get())),
        _ => None,
    };
    if let Some(change) = change {
        let now_ns = now_ns_opt.unwrap_or_else(crate::burst::dos_chipset_now_ns);
        record_vga_event(now_ns, change);
    }
}

/// Apply a fast-path `vga_out` write to `regs` and record any scanout-visible
/// register change for deferred VBlank beam replay.
#[inline]
pub(crate) fn vga_out_logged(
    regs: &planar::Registers,
    port: u16,
    value: u16,
    word: bool,
    now_ns_opt: Option<u64>,
) -> bool {
    let was_ac_pending = port == 0x3C0 && regs.ac_pending_data.get() != 0;
    let old_ac_index = if port == 0x3C0 { regs.ac_index.get() } else { 0 };
    let dac_offset = if port == 0x3C9 {
        usize::from(regs.dac_index.get()) * 3 + usize::from(regs.dac_wsub.get())
    } else {
        0
    };
    if !regs.vga_out(port, value, word) {
        return false;
    }
    record_port_change(regs, port, value, word, was_ac_pending, old_ac_index, dac_offset, now_ns_opt);
    true
}

/// Apply a full `port_write_full` write to `regs` and record any scanout-visible
/// register change for deferred VBlank beam replay.
#[inline]
pub(crate) fn vga_port_write_full_logged(
    regs: &planar::Registers,
    port: u16,
    value: u16,
    word: bool,
    now_ns_opt: Option<u64>,
) -> Option<(planar::CpuAperture, planar::CpuAperture, Option<(planar::VramLayout, planar::VramLayout)>)> {
    let was_ac_pending = port == 0x3C0 && regs.ac_pending_data.get() != 0;
    let old_ac_index = if port == 0x3C0 { regs.ac_index.get() } else { 0 };
    let dac_offset = if port == 0x3C9 {
        usize::from(regs.dac_index.get()) * 3 + usize::from(regs.dac_wsub.get())
    } else {
        0
    };
    let res = regs.port_write_full(port, value, word)?;
    record_port_change(regs, port, value, word, was_ac_pending, old_ac_index, dac_offset, now_ns_opt);
    Some(res)
}

/// Replay all queued timestamped VGA register events up to `cutoff_ns` against
/// `SHADOW_REGS_BUF` and `SHADOW_VRAM_BUF`, advancing `Scanout` at exact beam
/// scanlines and publishing any completed frame to `DOS_SURFACE_VA`. Events
/// newer than `cutoff_ns` (e.g. VBlank writes for the next frame) are preserved.
fn replay_legacy_scanout(p: &mut VgaPresenter, cutoff_ns: u64) {
    if !p.ensure_surface() {
        return;
    }
    let live_regs = unsafe { &*(VGA_USER_REGS_BASE as *const vga::registers::Registers) };
    let shadow_regs = shadow_vga_regs();
    if !p.shadow_synced {
        shadow_regs.copy_scanout_from(live_regs);
        p.shadow_synced = true;
        unsafe { VGA_EVENT_LEN = 0 };
    }
    let shadow_state = vga::VgaState::from_static_registers(shadow_regs);
    let scanout = p.scanout.get_or_insert_with(|| {
        let mem = vga::memory::Memory::from_bytes(unsafe {
            core::slice::from_raw_parts(
                core::ptr::addr_of!(SHADOW_VRAM_BUF.0) as *const core::sync::atomic::AtomicU8,
                4 * 65536,
            )
        });
        alloc::boxed::Box::new(vga::scanout::Scanout::new(&shadow_state, mem, p.fmt, cutoff_ns))
    });
    // Reserve enough for the largest legacy VGA mode (720x480).
    scanout.reserve(720 * 480, &mut p.front);

    let mut completed: Option<vga::VgaMode> = None;
    let count = unsafe { VGA_EVENT_LEN };
    let events = unsafe { &mut *core::ptr::addr_of_mut!(VGA_EVENT_LOG) };
    let mut split_idx = 0;
    while split_idx < count && events[split_idx].ns <= cutoff_ns {
        split_idx += 1;
    }
    let mut i = 0;
    while i < split_idx {
        let ev = events[i];
        let ts = ev.ns;
        if ts >= scanout.deadline_ns()
            && let Some(m) = scanout.advance_sync(ts, &mut p.front)
        {
            completed = Some(m);
        }
        apply_vga_event(shadow_regs, ev.change);
        i += 1;
        // Coalesce a contiguous DAC palette upload burst (e.g. 768x 0x3C9)
        // so we render pre-burst scanlines once before byte 0 and apply the
        // entire palette atomically without re-syncing `Pal` on every scanline.
        if matches!(ev.change, VgaRegChange::DacByte { .. }) {
            let mut prev_ns = ev.ns;
            while i < split_idx
                && matches!(events[i].change, VgaRegChange::DacByte { .. })
                && events[i].ns.saturating_sub(prev_ns) < 500_000
            {
                apply_vga_event(shadow_regs, events[i].change);
                prev_ns = events[i].ns;
                i += 1;
            }
        }
    }
    let rem = count - split_idx;
    if rem > 0 && split_idx > 0 {
        events.copy_within(split_idx..count, 0);
    }
    unsafe { VGA_EVENT_LEN = rem };
    if let Some(m) = scanout.advance_sync(cutoff_ns, &mut p.front) {
        completed = Some(m);
    }

    let Some(mode) = completed else {
        return;
    };
    let (w, h) = vga::dimensions(mode);
    let bytes = w
        .saturating_mul(h)
        .saturating_mul(usize::from(p.fmt.bytes_per_pixel));
    let cap = dos_abi::DOS_SURFACE_PAGES * 4096;
    if bytes == 0 || bytes > cap || p.front.len() < bytes {
        return;
    }
    unsafe {
        core::ptr::copy_nonoverlapping(
            p.front.as_ptr(),
            dos_abi::DOS_SURFACE_VA as usize as *mut u8,
            bytes,
        );
    }
    let rc = os_syscall5(
        dos_abi::SYS_DISPLAY,
        dos_abi::DISPLAY_SURFACE_PRESENT,
        w as u32,
        h as u32,
        0,
        0,
    );
    if rc != 0 {
        p.surface_mapped = false;
        p.active = false;
    } else {
        p.active = true;
    }
}

/// Schedule the next legacy VGA wakeup at `target_line` of the current or next
/// frame.
fn next_vga_line_ns(state: &vga::VgaState, now_ns: u64, target_line: u16) -> u64 {
    let t = state.timing();
    let fc = t.frame_clocks();
    if fc == 0 || t.horizontal_total == 0 || t.vertical_total == 0 {
        return now_ns.saturating_add(VGA_PRESENT_PERIOD_NS);
    }
    let line = u64::from(target_line % t.vertical_total);
    let target_in_frame = line * u64::from(t.horizontal_total);
    let clock = t.clock_at(now_ns);
    let cur_frame = clock / fc;
    let in_frame = clock % fc;
    let next_clock = if in_frame < target_in_frame {
        cur_frame * fc + target_in_frame
    } else {
        (cur_frame + 1) * fc + target_in_frame
    };
    t.time_at(next_clock).max(now_ns.saturating_add(200_000))
}

/// Render the emulated VGA/VBE registers + VRAM into `DOS_SURFACE_VA` at up to
/// 60 Hz and publish it via `DISPLAY_SURFACE_PRESENT`. Stands down when native
/// VGA or Voodoo owns the display. Returns `true` if a full render ran (so the
/// caller can re-tick audio immediately afterward).
pub(crate) fn tick_present(now_ns: u64, irq_pending: bool) -> bool {
    let p = unsafe { &mut *core::ptr::addr_of_mut!(VGA_PRESENTER) };
    if !is_emulated_vga() || crate::voodoo::is_presenting() {
        if p.active && !is_emulated_vga() {
            p.active = false;
            p.shadow_synced = false;
            p.vram_snapshot_ns = 0;
            p.scanout = None;
            unsafe { VGA_EVENT_LEN = 0 };
            let _ = os_syscall5(
                dos_abi::SYS_DISPLAY,
                dos_abi::DISPLAY_SURFACE_PRESENT,
                0,
                0,
                0,
                0,
            );
        }
        return false;
    }
    if p.last_present_ns != 0 && now_ns < p.last_present_ns {
        return false;
    }
    let regs = unsafe { &*(VGA_USER_REGS_BASE as *const vga::registers::Registers) };
    let state = vga::VgaState::from_static_registers(regs);
    if state.vbe_mode().is_none() {
        let t = state.timing();
        if p.vram_snapshot_ns == 0 {
            // Phase 1 (at `vertical_display - 40`, ~1.6 ms before `retrace_start`):
            // quickly snapshot the 256 KiB VRAM (~15 us) before the guest sees
            // VSync and erases sprites for the next frame, with plenty of margin
            // so host timer jitter can never overlap the ~63 us VSync pulse.
            snapshot_vram();
            p.vram_snapshot_ns = now_ns;
            p.last_present_ns = next_vga_line_ns(&state, now_ns, t.retrace_end.saturating_add(4));
            return false;
        }
        // Phase 2 (at `retrace_end + 4`, safely after VSync): VRAM is already
        // captured in `SHADOW_VRAM_BUF`, so yield to any pending SB/PIT IRQ
        // (up to 4 ms) before spending CPU time rendering the frame.
        if irq_pending && now_ns.saturating_sub(p.last_present_ns) < 4_000_000 {
            return false;
        }
        p.last_present_ns = now_ns.saturating_add(VGA_PRESENT_PERIOD_NS);
        p.vram_snapshot_ns = 0;
        replay_legacy_scanout(p, now_ns);
        let end_ns = crate::burst::dos_chipset_now_ns();
        let render_ns = end_ns.saturating_sub(now_ns);
        let min_next = end_ns.saturating_add(render_ns.saturating_mul(2));
        let snap_line = t
            .vertical_display
            .saturating_sub(40)
            .min(t.vertical_total.saturating_sub(1));
        p.last_present_ns = next_vga_line_ns(&state, end_ns, snap_line).max(min_next);
        return true;
    }
    if irq_pending && now_ns.saturating_sub(p.last_present_ns) < 4_000_000 {
        return false;
    }
    p.last_present_ns = now_ns.saturating_add(VGA_PRESENT_PERIOD_NS);
    p.shadow_synced = false;
    p.vram_snapshot_ns = 0;
    unsafe { VGA_EVENT_LEN = 0 };
    if !p.ensure_surface() {
        return false;
    }
    let Some(mode) = state.classify_mode() else {
        return false;
    };
    let (_, h) = vga::dimensions(mode);
    let Some((w, h)) = render_rows(p, &state, mode, now_ns, 0, h) else {
        return false;
    };
    let rc = os_syscall5(
        dos_abi::SYS_DISPLAY,
        dos_abi::DISPLAY_SURFACE_PRESENT,
        w as u32,
        h as u32,
        0,
        0,
    );
    let end_ns = crate::burst::dos_chipset_now_ns();
    let render_ns = end_ns.saturating_sub(now_ns);
    p.last_present_ns = end_ns.saturating_add(render_ns.saturating_mul(2).max(VGA_PRESENT_PERIOD_NS));
    if rc != 0 {
        p.surface_mapped = false;
        p.active = false;
        return true;
    }
    p.active = true;
    true
}
