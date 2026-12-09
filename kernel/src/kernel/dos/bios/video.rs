//! Boot-time ROM font seeding and codepage font installation.
//!
//! Runtime `INT 10h` video BIOS services (legacy + VBE + teletype) live in
//! Ring-3 `DOS.DLL` (`lib/dos/video.rs`) and call `SYS_DISPLAY` when driving
//! physical hardware.

use crate::Regs;
use crate::kernel::dos::{dos, machine, DosState};
use machine::write_u16;
use super::Bda;

/// The BIOS default text cursor: a two-scanline underline (start 6, end 7),
/// what a mode set installs in every text mode.
pub(super) const TEXT_CURSOR_SHAPE: u16 = 0x0607;

fn set_data_vector<A: crate::Core>(machine: &mut A, vector: u32, addr: u32) {
    write_u16(machine, 0, vector * 4, (addr & 0xF) as u16);
    write_u16(machine, 0, vector * 4 + 2, (addr >> 4) as u16);
}

fn rom_font_addr(glyph_h: u8) -> u32 {
    match glyph_h {
        8 => dos::font_8x8_addr(),
        14 => dos::font_8x14_addr(),
        _ => dos::font_8x16_addr(),
    }
}

fn publish_active_font<A: crate::Core>(machine: &mut A, glyph_h: u8) {
    set_data_vector(machine, 0x43, rom_font_addr(glyph_h));
}

pub(super) fn install_rom_font<A: crate::Core>(machine: &mut A) {
    let font8 = dos::font_8x8_addr();
    // CP437 8x8/8x14/8x16 and the F000:FA6E low-128 8x8 mirror are already
    // baked into the 64 KiB BIOS ROM image mapped at 0xF0000..0xFFFFF.
    // Patch the 3 font ROM pages only if a non-default codepage is active.
    let cp = lib::codepage::current_codepage();
    if cp.id != 437 {
        let font_page = (font8 as usize) / 4096;
        let fonts = cp.fonts();
        crate::kernel::memory::private_copy(machine, font_page, 3);
        machine.copy_to(font8 as u64, fonts.h8);
        machine.copy_to(dos::font_8x14_addr() as u64, fonts.h14);
        machine.copy_to(dos::font_8x16_addr() as u64, &fonts.h16);
        crate::kernel::memory::protect(machine, font_page, 3, false, true);
    }
    set_data_vector(machine, 0x1F, font8 + 128 * 8);
    publish_active_font(machine, 16); // POST starts in 80x25, 8x16 mode 3.
}

/// Seed the video BIOS static functionality table AH=1Bh points at — the VGA
/// capability set, matching what we actually emulate (all modes 0-13h, 200/350/
/// 400-line, DAC palette + colour paging, DCC available).
pub(super) fn seed_video_static_info<A: crate::Core>(machine: &mut A) {
    let mut t = [0u8; 16];
    t[0] = 0xFF; // modes 00h-07h supported
    t[1] = 0xE0; // modes 0Dh-0Fh
    t[2] = 0x0F; // modes 10h-13h
    t[7] = 0x07; // scan lines: 200, 350, 400
    t[8] = 4; // total text character blocks
    t[9] = 2; // max active text character blocks
    t[10] = 0xFF;
    t[11] = 0x0E;
    machine.copy_to((dos::video_static_info_addr() as usize) as u64, &t);
}

pub(in crate::kernel::dos) fn install_codepage_font<A: crate::Core>(
    machine: &mut A,
    bios_display: &mut crate::kernel::bios_display::BiosDisplayWorkspace<A>,
    dos: &mut DosState<A>,
    page: &lib::codepage::CodePage,
) -> bool {
    let fonts = page.fonts();
    let cell_height: u16 = bda_field!(machine, cell_height);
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
        let font_page = (dos::font_8x8_addr() as usize) / 4096;
        crate::kernel::memory::private_copy(machine, font_page, 3);
        machine.copy_to(dos::font_8x8_addr() as u64, fonts.h8);
        machine.copy_to(dos::font_8x14_addr() as u64, fonts.h14);
        machine.copy_to(dos::font_8x16_addr() as u64, &fonts.h16);
        crate::kernel::memory::protect(machine, font_page, 3, false, true);
    }
    installed
}
