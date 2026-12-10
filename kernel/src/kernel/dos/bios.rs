//! The DOS personality's own BIOS — Rust services behind a per-vector stub
//! array.
//!
//! DOS guests use one personality-owned firmware on every platform. Native
//! video firmware is isolated behind `BiosDisplayWorkspace`; it is never an
//! alternate DOS execution environment. The personality installs its IVT:
//! every IVT entry points into the ROM `0xCC` trap table (`ROM_SEG:FE70+vec`),
//! so any unhooked INT traps to the kernel and is serviced here in Rust.
//! Control slots live in the adjacent ROM range (`ROM_SEG:FF70+slot`), and
//! "has the guest hooked INT n?" is simply `IVT[n].segment != ROM_SEG`.
//!
//! This replaces the 16-bit C BIOS (`arch-interp/bios/bios.c`, compiled by
//! in-OS Turbo C and loaded at F000) that previously served the interpreter:
//! same services, but kernel-side Rust instead of guest code, owned by the
//! personality instead of one backend — a UEFI-booted metal machine gets it
//! for free.
//!
//! Guest-visible semantics are kept bit-for-bit where guests can observe
//! them: the BDA layout, the keyboard ring convention (head/tail stored as
//! offsets within segment 0x40), the equipment word, and the INT 10h
//! register contracts all match the old C BIOS.
//!
//! Keyboard and PIC services operate on the DOS machine's virtual devices.
//! Native video firmware remains isolated in its display workspace.

use crate::Regs;
use crate::kernel::thread;
use super::machine::{
    vm86_ip, vm86_iret,
};
use super::dosabi::ROM_SEG;

// ============================================================================
// BIOS Data Area — a typed Rust projection at linear 0x400 (segment 0x40)
// ============================================================================

/// The BDA fields this BIOS touches, as a `repr(C, packed)` projection of
/// linear 0x400 — the same pattern as `LowMem`: one source of truth for
/// offsets via `offset_of!`, never magic addresses in the handlers. Padding
/// fields position the named ones at their canonical spots (const-asserted
/// below); guests read the same bytes by hardcoded offset, so the layout is
/// ABI, not style.
#[repr(C, packed)]
pub(crate) struct Bda {
    /// 0x00: COM1-4 + LPT1-3 port addresses, EBDA segment.
    io_ports: [u16; 8],
    /// 0x10: equipment word. Bits 4-5 = 00 mean "EGA/VGA with its own BIOS" —
    /// games' adapter detection (e.g. SkyRoads) checks this alongside
    /// INT 10h AX=1A00.
    equipment: u16,
    _pad_12: u8,
    /// 0x13: conventional memory size in KB (INT 12h reads this).
    mem_size_kb: u16,
    _pad_15: [u8; 2],
    /// 0x17: keyboard shift/ctrl/alt flag byte (INT 16h AH=02).
    kb_flags: u8,
    _pad_18: [u8; 2],
    /// 0x1A/0x1C: keyboard ring head/tail. BIOS convention: these hold
    /// *offsets within segment 0x40* (so 0x1E..0x3E), not ring indices.
    kb_head: u16,
    kb_tail: u16,
    /// 0x1E: the 16-entry (scancode:ascii) ring itself.
    kb_ring: [u16; 16],
    /// 0x3E/0x3F: diskette calibration state and motor-status latch.
    _diskette_recalibration_status: u8,
    diskette_motor_status: u8,
    /// 0x40: ticks until the BIOS turns off the diskette motor. Programs also
    /// use this byte as a one-tick delay because the ROM BIOS decrements it in
    /// INT 08h even when no motor is active.
    diskette_motor_timeout: u8,
    _pad_41: [u8; 8],
    /// 0x49: current video mode.
    video_mode: u8,
    /// 0x4A: text columns.
    columns: u16,
    /// 0x4C: bytes per display page; 0x4E: active page byte offset.
    video_page_size: u16,
    video_page_start: u16,
    /// 0x50: cursor position per page (low byte = column, high byte = row).
    cursor_pos: [u16; 8],
    /// 0x60: cursor shape (CX of INT 10h AH=01).
    cursor_shape: u16,
    /// 0x62: active display page.
    active_page: u8,
    /// 0x63: CRTC base port (0x3D4 = colour).
    pub(super) crtc_base: u16,
    /// 0x65: current CGA Mode-Control (port 0x3D8) value.
    crt_mode_ctl: u8,
    /// 0x66: current CGA Colour-Select (port 0x3D9) value.
    crt_palette: u8,
    _pad_67: [u8; 5],
    /// 0x6C: BIOS tick count (18.2 Hz), advanced by INT 08h.
    tick_count: u32,
    /// 0x70: midnight rollover flag.
    tick_rollover: u8,
    _pad_71: [u8; 15],
    /// 0x80/0x82: ring buffer start/end offsets (again 0x40-segment offsets).
    kb_ring_start: u16,
    kb_ring_end: u16,
    /// 0x84: text rows - 1.
    rows_minus1: u8,
    /// 0x85: character cell height.
    cell_height: u16,
    _pad_87: [u8; 15],
    /// 0x96: keyboard flags 3. Bit 4 = enhanced (101/102-key) keyboard
    /// installed.
    kb_flags3: u8,
}

/// The BDA's canonical offsets are guest ABI — pin the projection to them.
const _: () = {
    use core::mem::offset_of;
    assert!(offset_of!(Bda, equipment) == 0x10);
    assert!(offset_of!(Bda, mem_size_kb) == 0x13);
    assert!(offset_of!(Bda, kb_flags) == 0x17);
    assert!(offset_of!(Bda, kb_head) == 0x1A);
    assert!(offset_of!(Bda, kb_ring) == 0x1E);
    assert!(offset_of!(Bda, diskette_motor_timeout) == 0x40);
    assert!(offset_of!(Bda, video_mode) == 0x49);
    assert!(offset_of!(Bda, columns) == 0x4A);
    assert!(offset_of!(Bda, cursor_pos) == 0x50);
    assert!(offset_of!(Bda, cursor_shape) == 0x60);
    assert!(offset_of!(Bda, active_page) == 0x62);
    assert!(offset_of!(Bda, crtc_base) == 0x63);
    assert!(offset_of!(Bda, crt_mode_ctl) == 0x65);
    assert!(offset_of!(Bda, crt_palette) == 0x66);
    assert!(offset_of!(Bda, tick_count) == 0x6C);
    assert!(offset_of!(Bda, kb_ring_start) == 0x80);
    assert!(offset_of!(Bda, rows_minus1) == 0x84);
    assert!(offset_of!(Bda, kb_flags3) == 0x96);
};

const VIDEO_MODE_FIELDS: usize = core::mem::offset_of!(Bda, video_mode);
const VIDEO_MODE_LEN: usize = core::mem::offset_of!(Bda, crt_palette) + 1 - VIDEO_MODE_FIELDS;
const VIDEO_GEOMETRY_FIELDS: usize = core::mem::offset_of!(Bda, rows_minus1);
const VIDEO_GEOMETRY_LEN: usize = core::mem::offset_of!(Bda, cell_height) + 2 - VIDEO_GEOMETRY_FIELDS;

/// BIOS state that follows the VGA across a successful DOS exec return.
pub struct BdaVideo {
    mode: [u8; VIDEO_MODE_LEN],
    geometry: [u8; VIDEO_GEOMETRY_LEN],
}

impl BdaVideo {
    pub(crate) fn capture(low_mem: &crate::kernel::platform::SharedPages) -> Self {
        let mut state = Self { mode: [0; VIDEO_MODE_LEN], geometry: [0; VIDEO_GEOMETRY_LEN] };
        low_mem.copy_from(Bda::BASE + VIDEO_MODE_FIELDS, &mut state.mode);
        low_mem.copy_from(Bda::BASE + VIDEO_GEOMETRY_FIELDS, &mut state.geometry);
        state
    }

    pub(super) fn restore(&self, low_mem: &crate::kernel::platform::SharedPages) {
        low_mem.copy_to(Bda::BASE + VIDEO_MODE_FIELDS, &self.mode);
        low_mem.copy_to(Bda::BASE + VIDEO_GEOMETRY_FIELDS, &self.geometry);
    }
}

impl Bda {
    pub(super) const BASE: usize = 0x400;

    pub(crate) fn video_mode(low_mem: &crate::kernel::platform::SharedPages) -> u8 {
        low_mem.read_u8(Self::BASE + core::mem::offset_of!(Self, video_mode))
    }

    pub(crate) fn tick_count(low_mem: &crate::kernel::platform::SharedPages) -> u32 {
        low_mem.read_u32(Self::BASE + core::mem::offset_of!(Self, tick_count))
    }

    pub(crate) fn set_page0_cursor(low_mem: &crate::kernel::platform::SharedPages, col: u8, row: u8) {
        let addr = Self::BASE + core::mem::offset_of!(Self, cursor_pos);
        low_mem.write_u16(addr, u16::from_le_bytes([col, row]));
    }
}

pub(super) mod video;

const KB_RING_FIRST: u16 = core::mem::offset_of!(Bda, kb_ring) as u16;
const KB3_ENHANCED: u8 = 0x10;

// ============================================================================
// Install
// ============================================================================

/// Install the personality BIOS: point all 256 IVT entries at the stub
/// array's vector view and seed the BDA. The stub bytes themselves are
/// filled by `setup_ivt` (one array serves vector and control views). The
/// kernel-DOS IVT redirects written after this overwrite their vectors with
/// identical values — the layering matches a real machine (BIOS first, DOS
/// on top). This is deliberately identical with or without a platform ROM.
pub(super) fn install<A: crate::Core>(
    machine: &mut A,
    low_mem: &crate::kernel::platform::SharedPages,
    custom_font: &mut Option<crate::kernel::platform::SharedPages>,
) {
    crate::compact_dbg_println!("DOS: installing substitute BIOS (vga_passthrough={})",
        crate::kernel::platform::get().vga_passthrough);
    // Serviced vectors use their own trap stub; unused vectors remain NULL.
    for n in 0..256usize {
        let serviced = matches!(n,
            0x00..=0x33 | 0x40..=0x46 | 0x4A..=0x4B | 0x67 | 0x70..=0x77);
        if !serviced {
            low_mem.write_u16(n * 4, 0);
            low_mem.write_u16(n * 4 + 2, 0);
            continue;
        }
        low_mem.write_u16(n * 4, super::dosabi::vector_slot_off(n as u8));
        low_mem.write_u16(n * 4 + 2, ROM_SEG);
    }
    seed_bda(low_mem);
    video::install_rom_font(machine, low_mem, custom_font);
}

/// Seed the BDA fields a real POST would have set.
fn seed_bda(low_mem: &crate::kernel::platform::SharedPages) {
    low_mem.copy_to(Bda::BASE, &[0u8; 0x100]);
    let cal = crate::kernel::clock::local_calendar();
    let secs = (cal[4] as u64) * 3600 + (cal[5] as u64) * 60 + cal[6] as u64;
    let ticks = (secs * 1_193_182 / 65_536) as u32;
    low_mem.write_u32(Bda::BASE + core::mem::offset_of!(Bda, tick_count), ticks);
    low_mem.write_u16(Bda::BASE + core::mem::offset_of!(Bda, mem_size_kb), 640);
    low_mem.write_u8(Bda::BASE + core::mem::offset_of!(Bda, video_mode), 3);
    low_mem.write_u16(Bda::BASE + core::mem::offset_of!(Bda, columns), 80);
    low_mem.write_u16(Bda::BASE + core::mem::offset_of!(Bda, video_page_size), 0x1000);
    low_mem.write_u16(Bda::BASE + core::mem::offset_of!(Bda, crtc_base), 0x03D4);
    low_mem.write_u8(Bda::BASE + core::mem::offset_of!(Bda, rows_minus1), 24);
    low_mem.write_u16(Bda::BASE + core::mem::offset_of!(Bda, cell_height), 16);
    low_mem.write_u16(Bda::BASE + core::mem::offset_of!(Bda, equipment), 0x0241);
    low_mem.write_u16(0x400, 0x3f8);
    low_mem.write_u16(Bda::BASE + core::mem::offset_of!(Bda, cursor_shape), video::TEXT_CURSOR_SHAPE);
    low_mem.write_u8(Bda::BASE + core::mem::offset_of!(Bda, crt_mode_ctl), 0x29);
    low_mem.write_u8(Bda::BASE + core::mem::offset_of!(Bda, crt_palette), 0x30);
    low_mem.write_u16(Bda::BASE + core::mem::offset_of!(Bda, kb_head), KB_RING_FIRST);
    low_mem.write_u16(Bda::BASE + core::mem::offset_of!(Bda, kb_tail), KB_RING_FIRST);
    low_mem.write_u16(Bda::BASE + core::mem::offset_of!(Bda, kb_ring_start), KB_RING_FIRST);
    low_mem.write_u16(Bda::BASE + core::mem::offset_of!(Bda, kb_ring_end), KB_RING_FIRST + 32);
    low_mem.write_u8(Bda::BASE + core::mem::offset_of!(Bda, kb_flags3), KB3_ENHANCED);
    video::seed_video_static_info(low_mem);
}

// ============================================================================
// Dispatch
// ============================================================================

/// Service an INT vector the kernel-DOS dispatcher doesn't own (called from
/// `rm_vector_dispatch`, CS == `ROM_SEG`). The guest's INT pushed
/// FLAGS/CS/IP; the stub's `CD 31` trapped with IP = vector*2 + 2. Unless a
/// service parks or chains, the frame is popped here — IRET semantics, like
/// the old C BIOS's `interrupt` handlers.
pub(super) fn dispatch<A: crate::Core>(
    machine: &mut A,
    _bios_display: &mut crate::kernel::bios_display::BiosDisplayWorkspace<A>,
    _dos: &mut super::DosState<A>,
    regs: &mut Regs,
) -> thread::KernelAction {
    let ip = vm86_ip(regs);
    let int_num = ip.wrapping_sub(super::dosabi::ROM_VEC_OFF + 1) as u8;

    match int_num {
        // INT 10h video BIOS runs in Ring-3 DOS.DLL (`lib/dos/video.rs`).
        0x10 => {}
        _ => {} // plain IRET — a real BIOS leaves no vector null
    }

    vm86_iret(machine, regs);
    thread::KernelAction::Done
}
