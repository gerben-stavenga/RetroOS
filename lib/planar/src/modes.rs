//! Pure `no_std` VGA mode tables, register-driven mode classification, and
//! default BIOS DAC/AC palettes. Shared by `//lib:vga` (kernel scanout) and
//! `//lib/dos:dos_dll_elf` (Ring-3 substitute video BIOS).

/// Which VGA mode the video memory is laid out for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum VgaMode {
    Text { cols: u16, rows: u16, cell_w: u8, cell_h: u8 },
    Mode13h,
    Cga4,
    Cga2,
    Planar16 { w: u16, h: u16, row_bytes: u16 },
    ModeX { w: u16, h: u16, row_bytes: u16 },
    LinearSvga { w: u16, h: u16, bpp: u8, pitch: u16 },
}

/// Output framebuffer dimensions for a mode.
pub const fn dimensions(mode: VgaMode) -> (usize, usize) {
    match mode {
        VgaMode::Mode13h => (320, 200),
        VgaMode::Text { cols, rows, cell_w, cell_h } =>
            (cols as usize * cell_w as usize, rows as usize * cell_h as usize),
        VgaMode::Cga4 => (320, 200),
        VgaMode::Cga2 => (640, 200),
        VgaMode::Planar16 { w, h, .. } => (w as usize, h as usize),
        VgaMode::ModeX { w, h, .. } => (w as usize, h as usize),
        VgaMode::LinearSvga { w, h, .. } => (w as usize, h as usize),
    }
}

/// A captured VGA register set, just the fields needed to classify the active
/// mode and address video memory.
#[derive(Clone, Copy)]
pub struct Regs {
    pub crtc: [u8; 25],
    pub seq: [u8; 5],
    pub gc: [u8; 9],
    pub misc: u8,
}

/// Derive the renderable `VgaMode` from registers only.
pub fn classify(r: &Regs) -> Option<VgaMode> {
    if r.gc[6] & 0x01 == 0 {
        let cols = r.crtc[1] as u16 + 1;
        let cell_h = (r.crtc[9] & 0x1F) + 1;
        let v_end = r.crtc[0x12] as u16
            | (((r.crtc[7] >> 1) & 1) as u16) << 8
            | (((r.crtc[7] >> 6) & 1) as u16) << 9;
        let rows = (v_end + 1) / u16::from(cell_h);
        let dot_w = if r.seq[1] & 0x01 != 0 { 8 } else { 9 };
        let h_repeat = if r.seq[1] & 0x08 != 0 { 2 } else { 1 };
        return Some(VgaMode::Text {
            cols: cols.max(1),
            rows: rows.max(1),
            cell_w: dot_w * h_repeat,
            cell_h,
        });
    }

    let chars = r.crtc[1] as u16 + 1;
    let w = chars * 8;
    let v_end = r.crtc[0x12] as u16
        | (((r.crtc[7] >> 1) & 1) as u16) << 8
        | (((r.crtc[7] >> 6) & 1) as u16) << 9;
    let mut h = v_end + 1;
    if r.crtc[9] & 0x80 != 0 {
        h /= 2;
    }
    let row_bytes = (r.crtc[0x13] as u16) * 2;

    if r.gc[5] & 0x40 != 0 {
        if r.seq[4] & 0x08 != 0 {
            return Some(VgaMode::Mode13h);
        }
        let mut w = chars * 4;
        let scan_div = ((r.crtc[9] & 0x1F) as u16 + 1)
            * if r.crtc[9] & 0x80 != 0 { 2 } else { 1 };
        let mut h = (v_end + 1) / scan_div.max(1);
        if !(160..=800).contains(&w) {
            w = if row_bytes != 0 { row_bytes * 4 } else { 320 };
        }
        if !(64..=480).contains(&h) {
            h = 200;
        }
        let row_bytes = if row_bytes != 0 { row_bytes } else { w / 4 };
        return Some(VgaMode::ModeX { w, h, row_bytes });
    }

    if r.gc[6] & 0x0C == 0x0C {
        return Some(if r.gc[5] & 0x20 != 0 { VgaMode::Cga4 } else { VgaMode::Cga2 });
    }

    Some(VgaMode::Planar16 { w, h, row_bytes })
}

/// Whether `r` describes the conventional colour 80x25 text environment.
pub fn is_standard_text(r: &Regs) -> bool {
    matches!(
        classify(r),
        Some(VgaMode::Text { cols: 80, rows: 25, cell_w: 9, cell_h: 16 })
    )
        && r.misc & 0x01 != 0
        && r.seq[0] & 0x03 == 0x03
        && r.seq[1] & 0x20 == 0
        && r.seq[4] & 0x0C == 0
        && r.gc[5] & 0x10 != 0
        && r.gc[6] & 0x0D == 0x0C
}

/// Canonical register file an IBM VGA BIOS programs for a legacy mode set.
pub fn bios_mode_regs(mode: u8) -> Option<Regs> {
    #[rustfmt::skip]
    const TEXT80: [u8; 25] = [0x5F,0x4F,0x50,0x82,0x55,0x81,0xBF,0x1F,0x00,0x4F,0x0D,0x0E,0,0,0,0,0x9C,0x8E,0x8F,0x28,0x1F,0x96,0xB9,0xA3,0xFF];
    #[rustfmt::skip]
    const TEXT40: [u8; 25] = [0x2D,0x27,0x28,0x90,0x2B,0xA0,0xBF,0x1F,0x00,0x4F,0x0D,0x0E,0,0,0,0,0x9C,0x8E,0x8F,0x14,0x1F,0x96,0xB9,0xA3,0xFF];
    #[rustfmt::skip]
    const CGA320: [u8; 25] = [0x2D,0x27,0x28,0x90,0x2B,0x80,0xBF,0x1F,0x00,0xC1,0,0,0,0,0,0,0x9C,0x8E,0x8F,0x14,0x00,0x96,0xB9,0xA2,0xFF];
    #[rustfmt::skip]
    const CGA640: [u8; 25] = [0x5F,0x4F,0x50,0x82,0x54,0x80,0xBF,0x1F,0x00,0xC1,0,0,0,0,0,0,0x9C,0x8E,0x8F,0x28,0x00,0x96,0xB9,0xC2,0xFF];
    #[rustfmt::skip]
    const EGA320: [u8; 25] = [0x2D,0x27,0x28,0x90,0x2B,0x80,0xBF,0x1F,0x00,0xC0,0,0,0,0,0,0,0x9C,0x8E,0x8F,0x14,0x00,0x96,0xB9,0xE3,0xFF];
    #[rustfmt::skip]
    const EGA640: [u8; 25] = [0x5F,0x4F,0x50,0x82,0x54,0x80,0xBF,0x1F,0x00,0xC0,0,0,0,0,0,0,0x9C,0x8E,0x8F,0x28,0x00,0x96,0xB9,0xE3,0xFF];
    #[rustfmt::skip]
    const EGA350: [u8; 25] = [0x5F,0x4F,0x50,0x82,0x54,0x80,0xBF,0x1F,0x00,0x40,0,0,0,0,0,0,0x83,0x85,0x5D,0x28,0x0F,0x63,0xBA,0xE3,0xFF];
    #[rustfmt::skip]
    const VGA480: [u8; 25] = [0x5F,0x4F,0x50,0x82,0x54,0x80,0x0B,0x3E,0x00,0x40,0,0,0,0,0,0,0xEA,0x8C,0xDF,0x28,0x00,0xE7,0x04,0xE3,0xFF];
    #[rustfmt::skip]
    const M13:    [u8; 25] = [0x5F,0x4F,0x50,0x82,0x54,0x80,0xBF,0x1F,0x00,0x41,0,0,0,0,0,0,0x9C,0x8E,0x8F,0x28,0x40,0x96,0xB9,0xA3,0xFF];

    let (misc, s1, s2, s4, g5, g6, g7, crtc): (u8, u8, u8, u8, u8, u8, u8, &[u8; 25]) = match mode {
        0x00 | 0x01 => (0x67, 0x08, 0x03, 0x02, 0x10, 0x0E, 0x00, &TEXT40),
        0x02 | 0x03 | 0x07 => (0x67, 0x00, 0x03, 0x02, 0x10, 0x0E, 0x00, &TEXT80),
        0x04 | 0x05 => (0x63, 0x09, 0x03, 0x02, 0x30, 0x0F, 0x00, &CGA320),
        0x06 => (0x63, 0x01, 0x01, 0x06, 0x00, 0x0D, 0x00, &CGA640),
        0x0D => (0x63, 0x09, 0x0F, 0x06, 0x00, 0x05, 0x0F, &EGA320),
        0x0E => (0x63, 0x01, 0x0F, 0x06, 0x00, 0x05, 0x0F, &EGA640),
        0x0F => (0xA2, 0x01, 0x0F, 0x06, 0x00, 0x05, 0x0F, &EGA350),
        0x10 => (0xA3, 0x01, 0x0F, 0x06, 0x00, 0x05, 0x0F, &EGA350),
        0x11 => (0xE3, 0x01, 0x01, 0x06, 0x00, 0x05, 0x0F, &VGA480),
        0x12 => (0xE3, 0x01, 0x0F, 0x06, 0x00, 0x05, 0x0F, &VGA480),
        0x13 => (0x63, 0x01, 0x0F, 0x0E, 0x40, 0x05, 0x0F, &M13),
        _ => return None,
    };
    let mut gc = [0u8; 9];
    gc[5] = g5;
    gc[6] = g6;
    gc[7] = g7;
    gc[8] = 0xFF;
    Some(Regs { crtc: *crtc, seq: [0x03, s1, s2, 0x00, s4], gc, misc })
}

fn required_bios_mode_regs(mode: u8) -> Regs {
    bios_mode_regs(mode)
        .unwrap_or_else(|| panic!("required BIOS mode {:#x} has no register table", mode))
}

pub fn bios_mode3_regs() -> Regs { required_bios_mode_regs(3) }
pub fn bios_mode13_regs() -> Regs { required_bios_mode_regs(0x13) }

#[rustfmt::skip]
pub const EGA16: [(u8, u8, u8); 16] = [
    ( 0,  0,  0), ( 0,  0, 42), ( 0, 42,  0), ( 0, 42, 42),
    (42,  0,  0), (42,  0, 42), (42, 21,  0), (42, 42, 42),
    (21, 21, 21), (21, 21, 63), (21, 63, 21), (21, 63, 63),
    (63, 21, 21), (63, 21, 63), (63, 63, 21), (63, 63, 63),
];

pub const VGA_TEXT_AC_PALETTE: [u8; 16] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x14, 0x07,
    0x38, 0x39, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F,
];

pub fn fill_fallback_palette(p: &mut [u8; 768]) {
    fill_vga_palette(p);
}

pub fn palette_rgb332() -> [u8; 768] {
    let mut p = [0u8; 768];
    for i in 0..256usize {
        p[i * 3] = (((i >> 5) & 0x7) * 63 / 7) as u8;
        p[i * 3 + 1] = (((i >> 2) & 0x7) * 63 / 7) as u8;
        p[i * 3 + 2] = ((i & 0x3) * 63 / 3) as u8;
    }
    p
}

pub fn fill_vga_palette(p: &mut [u8; 768]) {
    p.fill(0);
    for (entry, &(r, g, b)) in p.chunks_exact_mut(3).zip(EGA16.iter()) {
        entry.copy_from_slice(&[r, g, b]);
    }
    let greys = [0, 5, 8, 11, 14, 17, 20, 24, 28, 32, 36, 40, 45, 50, 56, 63];
    for (entry, grey) in p[16 * 3..32 * 3].chunks_exact_mut(3).zip(greys) {
        entry.fill(grey);
    }
    let rings = [
        [0, 16, 31, 47, 63], [31, 39, 47, 55, 63], [45, 49, 54, 58, 63],
        [0, 7, 14, 21, 28], [14, 17, 21, 24, 28], [20, 22, 24, 26, 28],
        [0, 4, 8, 12, 16], [8, 10, 12, 14, 16], [11, 12, 13, 15, 16],
    ];
    for (ring, levels) in rings.iter().enumerate() {
        let lo = levels[0];
        let hi = levels[4];
        for hue in 0..24 {
            let up = levels[hue % 4];
            let down = levels[4 - hue % 4];
            let rgb = match hue / 4 {
                0 => [up, lo, hi],
                1 => [hi, lo, down],
                2 => [hi, up, lo],
                3 => [down, hi, lo],
                4 => [lo, hi, up],
                _ => [lo, down, hi],
            };
            let offset = (32 + ring * 24 + hue) * 3;
            p[offset..offset + 3].copy_from_slice(&rgb);
        }
    }
}

pub fn fallback_palette() -> [u8; 768] {
    let mut p = [0u8; 768];
    fill_fallback_palette(&mut p);
    p
}

pub fn ega_dac() -> [u8; 768] {
    let mut p = [0; 768];
    for v in 0..64usize {
        p[v * 3] = (42 * ((v >> 2) & 1) + 21 * ((v >> 5) & 1)) as u8;
        p[v * 3 + 1] = (42 * ((v >> 1) & 1) + 21 * ((v >> 4) & 1)) as u8;
        p[v * 3 + 2] = (42 * (v & 1) + 21 * ((v >> 3) & 1)) as u8;
    }
    p
}

pub fn ega_200line_dac() -> [u8; 768] {
    let mut p = [0; 768];
    for v in 0..64usize {
        let rgbi = (((v >> 4) & 1) << 3)
            | (((v >> 2) & 1) << 2)
            | (((v >> 1) & 1) << 1)
            | (v & 1);
        let (r, g, b) = EGA16[rgbi];
        p[v * 3] = r;
        p[v * 3 + 1] = g;
        p[v * 3 + 2] = b;
    }
    p
}
