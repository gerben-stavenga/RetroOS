//! Boot-time ROM font seeding and codepage font installation.
//!
//! Runtime `INT 10h` video BIOS services (legacy + VBE + teletype) live in
//! Ring-3 `DOS.DLL` (`lib/dos/video.rs`) and call `SYS_DISPLAY` when driving
//! physical hardware.

use crate::Regs;
use crate::kernel::dos::{dos, machine, DosState};
use crate::kernel::platform::SharedPages;
use super::Bda;

/// The BIOS default text cursor: a two-scanline underline (start 6, end 7),
/// what a mode set installs in every text mode.
pub(super) const TEXT_CURSOR_SHAPE: u16 = 0x0607;

fn set_data_vector(low_mem: &SharedPages, vector: usize, addr: u32) {
    low_mem.write_u16(vector * 4, (addr & 0xF) as u16);
    low_mem.write_u16(vector * 4 + 2, (addr >> 4) as u16);
}

fn rom_font_addr(glyph_h: u8) -> u32 {
    match glyph_h {
        8 => dos::font_8x8_addr(),
        14 => dos::font_8x14_addr(),
        _ => dos::font_8x16_addr(),
    }
}

fn publish_active_font(low_mem: &SharedPages, glyph_h: u8) {
    set_data_vector(low_mem, 0x43, rom_font_addr(glyph_h));
}

fn map_custom_font_pages<A: crate::Core>(
    machine: &mut A,
    slot: &mut Option<SharedPages>,
    cp: &lib::codepage::CodePage,
) {
    let font8 = dos::font_8x8_addr() as usize;
    let font_page = font8 / 4096;
    let fonts = cp.fonts();
    let pages = SharedPages::allocate(3);
    pages.copy_to(0, fonts.h8);
    pages.copy_to(dos::font_8x14_addr() as usize - font8, fonts.h14);
    pages.copy_to(dos::font_8x16_addr() as usize - font8, &fonts.h16);
    pages.map_ro(machine, font_page, 3);
    *slot = Some(pages);
}

pub(super) fn install_rom_font<A: crate::Core>(
    machine: &mut A,
    low_mem: &SharedPages,
    custom_font: &mut Option<SharedPages>,
) {
    let font8 = dos::font_8x8_addr();
    let cp = lib::codepage::current_codepage();
    if cp.id != 437 {
        map_custom_font_pages(machine, custom_font, cp);
    }
    set_data_vector(low_mem, 0x1F, font8 + 128 * 8);
    publish_active_font(low_mem, 16); // POST starts in 80x25, 8x16 mode 3.
}

/// Seed the video BIOS static functionality table AH=1Bh points at — the VGA
/// capability set, matching what we actually emulate (all modes 0-13h, 200/350/
/// 400-line, DAC palette + colour paging, DCC available).
pub(super) fn seed_video_static_info(low_mem: &SharedPages) {
    let mut t = [0u8; 16];
    t[0] = 0xFF; // modes 00h-07h supported
    t[1] = 0xE0; // modes 0Dh-0Fh
    t[2] = 0x0F; // modes 10h-13h
    t[7] = 0x07; // scan lines: 200, 350, 400
    t[8] = 4; // total text character blocks
    t[9] = 2; // max active text character blocks
    t[10] = 0xFF;
    t[11] = 0x0E;
    low_mem.copy_to(dos::video_static_info_addr() as usize, &t);
}

pub(in crate::kernel::dos) fn install_codepage_font<A: crate::Core>(
    machine: &mut A,
    bios_display: &mut crate::kernel::bios_display::BiosDisplayWorkspace<A>,
    dos: &mut DosState<A>,
    page: &lib::codepage::CodePage,
) -> bool {
    let fonts = page.fonts();
    let cell_height = dos.low_mem.read_u16(Bda::BASE + core::mem::offset_of!(Bda, cell_height));
    let height = match cell_height as usize {
        8 => 8,
        14 => 14,
        _ => 16,
    };
    let font: &[u8] = match height { 8 => fonts.h8, 14 => fonts.h14, _ => &fonts.h16 };
    let installed = if let Some(display) = dos.pc.vga.native_mut() {
        let mut call = Regs::empty();
        call.rax = 0x1100;
        call.rbx = (height as u64) << 8;
        call.rcx = 256;
        display.cap_mut().bios_font_call(machine, bios_display, &mut call, Some(font)).is_ok()
    } else {
        machine::vga::bios_load_font(&mut dos.pc.vga, 0, 0, font, height);
        machine::vga::bios_load_font(&mut dos.pc.vga, 1, 0, font, height);
        true
    };
    if installed {
        map_custom_font_pages(machine, &mut dos.custom_font, page);
    }
    installed
}
