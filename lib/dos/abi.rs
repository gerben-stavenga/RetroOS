//! Shared ABI constants between the RetroOS kernel and the userspace DOS
//! runtime (`RETROOS/DOS.DLL` + `RETROOS/BIOS.ROM`).
//!
//! Single source of truth for fixed virtual addresses, `LowMem` offsets, LDT
//! selectors, and fixed entry-point offsets across `kernel`, `dos_dll`, and
//! `rm_bridge`.

#![no_std]

pub mod mcb;

/// Flat Ring-3 GDT selectors (base 0, limit 4 GiB, D/B=1).
pub const USER_CS: u16 = 0x23;
pub const USER_DS: u16 = 0x2B;

/// Kernel-owned LDT indices and Ring-3 selectors (`TI=1, RPL=3`).
pub const ROM_LDT_IDX: usize = 4;
pub const LOW_MEM_LDT_IDX: usize = 5;
pub const USER_INT_LDT_IDX: usize = 7;

pub const ROM_SEL: u16 = ((ROM_LDT_IDX as u16) << 3) | 4 | 3;
pub const LOW_MEM_SEL: u16 = ((LOW_MEM_LDT_IDX as u16) << 3) | 4 | 3;
pub const USER_INT_SEL: u16 = ((USER_INT_LDT_IDX as u16) << 3) | 4 | 3;

/// Shared 32-bit Ring-3 DOS personality DLL (`RETROOS/DOS.DLL`), mapped RO+X.
pub const DOS_DLL_BASE: u32 = 0xBF00_0000;
/// Per-process private RW stack/state for `DOS.DLL` (`0xBF80_0000..0xBF80_3FFF`).
pub const DOS_DLL_DATA_BASE: u32 = 0xBF80_0000;
pub const DOS_DLL_DATA_PAGES: usize = 4;
/// LIFO flat stack pointer slot at `[DOS_DLL_DATA_BASE]` (init `0xBF80_4000`).
pub const DLL_SP_ADDR: u32 = DOS_DLL_DATA_BASE;
/// Linear address of `LowMem::cdrom_header` (populated by kernel in `setup_ivt`).
pub const DLL_CDROM_HEADER_ADDR: u32 = DOS_DLL_DATA_BASE + 0x04;
/// Linear address of `LowMem::boot_psp + INDOS_FLAG_OFFSET`.
pub const DLL_INDOS_FLAG_ADDR: u32 = DOS_DLL_DATA_BASE + 0x08;
/// DOS verify flag (`INT 21h AH=2Eh/54h`), stored in per-process DLL state.
pub const DLL_VERIFY_FLAG_ADDR: u32 = DOS_DLL_DATA_BASE + 0x0C;
/// Linear address of `LowMem::lol` (List of Lists, `INT 21h AH=52h`).
pub const DLL_LOL_ADDR: u32 = DOS_DLL_DATA_BASE + 0x10;
/// Current DOS DTA linear address (`INT 21h AH=1Ah/2Fh`).
pub const DLL_DTA_ADDR: u32 = DOS_DLL_DATA_BASE + 0x14;
/// Current DOS PSP segment (`INT 21h AH=50h/51h/62h`, MCB owner for `AH=48h`).
pub const DLL_CURRENT_PSP_ADDR: u32 = DOS_DLL_DATA_BASE + 0x18;
/// DOS allocation strategy (`INT 21h AH=58h AL=00h/01h`).
pub const DLL_ALLOC_STRATEGY_ADDR: u32 = DOS_DLL_DATA_BASE + 0x1A;
/// DOS UMB link state (`INT 21h AH=58h AL=02h/03h`).
pub const DLL_UMB_LINK_ADDR: u32 = DOS_DLL_DATA_BASE + 0x1C;

/// Ring-3 fast-file table in `DOS.DLL` private RW state (`0xBF80_0100..0xBF80_02FF`).
/// 32 handles × 16 bytes: `[base_va: u32, size: u32, pos: u32, flags: u32]`.
pub const FAST_FILE_TABLE: u32 = DOS_DLL_DATA_BASE + 0x100;
pub const FAST_FILE_MAP_BASE: u32 = 0xB800_0000;
pub const FAST_FILE_SLOT_SPAN: u32 = 0x0010_0000; // 1 MiB per handle
pub const FAST_FILE_MAX: u32 = 32;

/// Fixed `LowMem` addresses (linear `< 0x1000`, accessed directly in `USER_DS`).
pub const PM_VECTORS: u32 = 0x0500;
pub const DPMI_CLIENT_USE32: u32 = 0x0D00;
pub const DPMI_FORCED_TF: u32 = 0x0D01;
pub const DPMI_RM_SP: u32 = 0x0D02;
pub const DPMI_TOGGLE_SP: u32 = 0x0D04;
pub const DPMI_JMP_OFF: u32 = 0x0D06;
pub const DPMI_JMP_SEL: u32 = 0x0D0A;
pub const DPMI_ACTIVE_FRAME: u32 = 0x0D0C;
pub const DPMI_TOGGLE_STACK_TOP: u32 = 0x0D30;

/// Fixed offsets inside `USER_INT_SEL` (`DOS_DLL_BASE`, page 0 `< 0x1000`).
pub const DLL_VEC_FALLBACK_OFF: u32 = 0x0800;
pub const DLL_CHAIN_FALLBACK_OFF: u32 = 0x0804;
pub const DLL_CHAIN_TABLE_OFF: u32 = 0x0808;
pub const DLL_RETF32_OFF: u32 = 0x0838;
pub const DLL_RAW_RM_TO_PM_OFF: u16 = 0x0840;
pub const DLL_RM_CALL_DONE_OFF: u16 = 0x0848;
pub const DLL_VM86_ENTRY_OFF: u16 = 0x0850;

/// Fixed offsets in the 16-bit BIOS ROM (`0xF000` / `ROM_SEL`, `rm_bridge.rs`).
pub const ROM_SEG: u16 = 0xF000;
pub const ROM_RETF16_OFF: u32 = 0xB800;
pub const ROM_TOGGLE_VM86_OFF: u32 = 0xB804;
pub const ROM_RAW_PM_TO_RM_OFF: u32 = 0xB808;
pub const ROM_RAW_RM_TO_PM_OFF: u32 = 0xB840;
pub const ROM_RM_CALL_16_OFF: u32 = 0xB880;
pub const ROM_VM86_INT21_OFF: u16 = 0xB980;
pub const ROM_VM86_INT2F_OFF: u16 = 0xB988;
pub const ROM_FROM_DLL_16_OFF: u32 = 0xB990;
pub const ROM_VEC_OFF: u16 = 0xFE70;
pub const ROM_CTRL_XMS_OFF: u16 = 0xFF70;
pub const ROM_CTRL_DPMI_ENTRY_OFF: u16 = 0xFF71;
