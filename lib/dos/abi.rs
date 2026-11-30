//! Shared ABI constants between the RetroOS kernel and the userspace DOS
//! runtime (`RETROOS/DOS.DLL` + `RETROOS/BIOS.ROM`).
//!
//! Single source of truth for fixed virtual addresses, `LowMem` offsets, LDT
//! selectors, and fixed entry-point offsets across `kernel`, `dos_dll`, and
//! `rm_bridge`.

#![no_std]

pub mod bios_syms;
pub mod mcb;
pub use bios_syms::*;

/// Generic ASCII case-insensitive pathname lookup, preserving link spelling.
/// Args: path pointer/length, output pointer/capacity. Returns output length.
pub const SYS_LOOKUP_CASE: u32 = 321;

/// Native paths include the DOS drive mount prefix as well as the guest path.
/// A 260-byte LFN plus a 126-byte mount prefix must fit without truncation.
pub const VFS_PATH_CAPACITY: usize = 512;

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
pub const HOST_STACK_PM16_SEL: u16 = (8 << 3) | 4 | 3;
pub const HOST_STACK_PM32_SEL: u16 = (9 << 3) | 4 | 3;

/// Shared 32-bit Ring-3 DOS personality DLL (`RETROOS/DOS.DLL`), mapped RO+X.
pub const DOS_DLL_BASE: u32 = 0xBF00_0000;
/// Per-process private RW stack/state for `DOS.DLL` (`0xBF80_0000..0xBF82_DFFF`).
pub const DOS_DLL_DATA_BASE: u32 = 0xBF80_0000;
pub const DOS_DLL_DATA_PAGES: usize = 46;
/// Main `DOS.DLL` LIFO stack top (`0xBF82_E000`, 32 KiB stack `0xBF82_6000..0xBF82_DFFF`).
pub const DLL_MAIN_STACK_TOP: u32 = DOS_DLL_DATA_BASE + 0x2E000;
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
/// Current DOS drive letter (`'A'..='L'`).
pub const DLL_CURRENT_DRIVE_ADDR: u32 = DOS_DLL_DATA_BASE + 0x1E;
/// Highest drive count (`LASTDRIVE`, e.g. `12`).
pub const DLL_LAST_DRIVE_ADDR: u32 = DOS_DLL_DATA_BASE + 0x1F;
/// Last DOS extended error code (`INT 21h AH=59h`).
pub const DLL_LAST_ERROR_ADDR: u32 = DOS_DLL_DATA_BASE + 0x20;
/// Round-robin next FindFirst/FindNext search slot index.
pub const DLL_SEARCH_NEXT_ADDR: u32 = DOS_DLL_DATA_BASE + 0x22;
/// Monotonic sequence counter for `INT 21h AH=5Ah` temporary files.
pub const DLL_TEMP_SEQ_ADDR: u32 = DOS_DLL_DATA_BASE + 0x24;
/// Pending second byte (scancode) of an extended DOS console key (`0` = none).
/// Placed in `LowMem` (`0x0D0E`) so both 16-bit `BIOS.ROM` and 32-bit `DOS.DLL`
/// can access it directly without trapping.
pub const DLL_PENDING_CHAR_ADDR: u32 = 0x0D0E;
/// Non-zero when hosted by a Win16 process (flat `USER_CS` fallback & monotonic clock).
pub const DLL_WIN16_MODE_ADDR: u32 = DOS_DLL_DATA_BASE + 0x27;
/// Linear address of `LowMem::allocation_media` (26 bytes, for `INT 21h AH=1Bh/1Ch`).
pub const DLL_ALLOC_MEDIA_ADDR: u32 = DOS_DLL_DATA_BASE + 0x28;
/// Active DOS country code (`INT 21h AH=38h`), published by kernel.
pub const DLL_COUNTRY_ID_ADDR: u32 = DOS_DLL_DATA_BASE + 0x2C;
/// Active DOS code page ID (`INT 21h AX=6601h`), published by kernel.
pub const DLL_CODEPAGE_ADDR: u32 = DOS_DLL_DATA_BASE + 0x2E;
/// System OEM code page ID (`INT 21h AX=6601h`), published by kernel.
pub const DLL_OEM_CODEPAGE_ADDR: u32 = DOS_DLL_DATA_BASE + 0x30;
/// Non-zero while an in-process `INT 21h AH=4Bh` EXEC parent is suspended.
pub const DLL_HAS_EXEC_PARENT_ADDR: u32 = DOS_DLL_DATA_BASE + 0x32;
/// Non-zero while a DPMI session is active (hides EMS from PM clients).
pub const DLL_DPMI_ACTIVE_ADDR: u32 = DOS_DLL_DATA_BASE + 0x33;
/// Active DPMI session owner ID in `DLL_EXTMEM_ADDR` (0 = none).
pub const DLL_DPMI_OWNER_ADDR: u32 = DOS_DLL_DATA_BASE + 0x34;
/// Active DPMI session linear lower bound (`mem_start`, MiB-aligned).
pub const DLL_DPMI_MEM_START_ADDR: u32 = DOS_DLL_DATA_BASE + 0x38;
/// Optional XMS AH=08h reporting cap in KB (0 = default `u16::MAX`, `32767` for Aladdin).
pub const DLL_XMS_REPORT_LIMIT_ADDR: u32 = DOS_DLL_DATA_BASE + 0x3C;
/// Last child process exit status (`INT 21h AH=4Dh`: AH=term type, AL=exit code).
pub const DLL_LAST_CHILD_STATUS_ADDR: u32 = DOS_DLL_DATA_BASE + 0x3E;
/// Far pointer to the real-mode DOS case-map routine (`INT 21h AH=38h` offset `+12h`).
pub const DLL_COUNTRY_UPCASE_PTR_ADDR: u32 = DOS_DLL_DATA_BASE + 0x40;
/// Active in-process `AH=4Bh` EXEC child PSP segment (`0` = none), written by `loader::boot_load`.
pub const DLL_EXEC_CHILD_PSP_ADDR: u32 = DOS_DLL_DATA_BASE + 0x60;
/// Protected-mode PSP segment → LDT selector cache (`0xBF80_0080..0xBF80_00BF`).
/// 16 slots × 4 bytes: `[segment: u16, selector: u16]`. Slot 0 is seeded with
/// `(initial_psp, PSP_SEL)` on DPMI entry.
pub const DLL_PSP_CACHE_ADDR: u32 = DOS_DLL_DATA_BASE + 0x80;
pub const DLL_PSP_CACHE_SLOTS: usize = 16;

/// Ring-3 FindFirst/FindNext search table (`0xBF80_1000..0xBF80_18FF`): 8 slots × 288 bytes.
pub const DLL_SEARCH_TABLE_ADDR: u32 = DOS_DLL_DATA_BASE + 0x1000;
pub const DLL_SEARCH_SLOTS: usize = 8;
pub const DLL_SEARCH_SLOT_STRIDE: u32 = 288;
/// Ring-3 FCB FindFirst/FindNext state (`0xBF80_1900..0xBF80_1A2F`, 304 bytes).
pub const DLL_FCB_SEARCH_ADDR: u32 = DOS_DLL_DATA_BASE + 0x1900;
/// Ring-3 LFN FindFirst/FindNext search table (`0xBF80_2000..0xBF80_31FF`): 8 slots × 576 bytes.
pub const DLL_LFN_SEARCH_TABLE_ADDR: u32 = DOS_DLL_DATA_BASE + 0x2000;
pub const DLL_LFN_SEARCH_SLOTS: usize = 8;
pub const DLL_LFN_SEARCH_SLOT_STRIDE: u32 = 576;
/// Per-drive LFN CWD table (`0xBF80_3200..0xBF80_3E2F`): 12 drives × 260 bytes.
pub const DLL_LFN_CWDS_ADDR: u32 = DOS_DLL_DATA_BASE + 0x3200;
pub const DLL_LFN_CWD_STRIDE: u32 = 260;
/// Shared `INT 33h` Microsoft Mouse driver state in `LowMem` (`0x0000:0D30..0D7F`,
/// immediately after `dpmi_toggle_stack`) so both 16-bit `BIOS.ROM` and 32-bit
/// `DOS.DLL` / kernel can access it directly without mode switches or traps.
pub const DLL_MOUSE_STATE_ADDR: u32 = 0x0D30;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SharedMouseState {
    pub x: i16,
    pub y: i16,
    pub min_x: i16,
    pub max_x: i16,
    pub min_y: i16,
    pub max_y: i16,
    pub accum_dx: i32,
    pub accum_dy: i32,
    pub press_count: [u16; 3],
    pub release_count: [u16; 3],
    pub last_press_x: [i16; 3],
    pub last_press_y: [i16; 3],
    pub last_release_x: [i16; 3],
    pub last_release_y: [i16; 3],
    pub cb_off: u32,
    pub cb_mask: u16,
    pub cb_seg: u16,
    pub pending_cond: u16,
    pub last_dx: i16,
    pub last_dy: i16,
    pub drawn_at: u16, // 0xFFFF = not drawn
    pub buttons: u8,
    pub show_count: i8, // starts at 1 (hidden)
    pub saved_attr: u8,
    pub cb_is_pm: u8,
    pub initialized: u8,
    pub _pad: [u8; 3],
}

const _: () = assert!(core::mem::size_of::<SharedMouseState>() == 80);

impl SharedMouseState {
    pub const SIZE: usize = 80;

    pub const fn reset_state() -> Self {
        Self {
            x: 0,
            y: 0,
            min_x: 0,
            max_x: 639,
            min_y: 0,
            max_y: 199,
            accum_dx: 0,
            accum_dy: 0,
            press_count: [0; 3],
            release_count: [0; 3],
            last_press_x: [0; 3],
            last_press_y: [0; 3],
            last_release_x: [0; 3],
            last_release_y: [0; 3],
            cb_off: 0,
            cb_mask: 0,
            cb_seg: 0,
            pending_cond: 0,
            last_dx: 0,
            last_dy: 0,
            drawn_at: 0xFFFF,
            buttons: 0,
            show_count: 1,
            saved_attr: 0,
            cb_is_pm: 0,
            initialized: 1,
            _pad: [0; 3],
        }
    }

    pub fn from_bytes(bytes: [u8; Self::SIZE]) -> Self {
        unsafe { core::mem::transmute(bytes) }
    }

    pub fn to_bytes(self) -> [u8; Self::SIZE] {
        unsafe { core::mem::transmute(self) }
    }
}
/// Ring-3 extended-memory manager + XMS + EMS state (`0xBF80_4000..0xBF80_7FFF`, 16 KiB).
/// Layout at `DLL_EXTMEM_ADDR`:
///   +0x0000: `next_owner: u32` (0 → initialized to 3 on first use)
///   +0x0004: `general_high_water: u32` (0 → initialized to `0x0050_0000`)
///   +0x0008: `block_count: u32` (active entries in `blocks[..512]`)
///   +0x000C: `reserved: u32`
///   +0x0010..+0x1810: `blocks: [ExtMemBlock; 512]` (each 12 bytes: `base: u32, size: u32, owner: u32`)
///   +0x1900..: `XmsState` + `EmsState` (private to `DOS.DLL`)
pub const DLL_EXTMEM_ADDR: u32 = DOS_DLL_DATA_BASE + 0x4000;
pub const EXTMEM_MAX_BLOCKS: usize = 512;
pub const EXTMEM_GENERAL_BASE: u32 = 0x0050_0000;
pub const EXTMEM_GENERAL_LIMIT: u32 = 0x4000_0000;
pub const EXTMEM_XMS_OWNER: u32 = 1;
pub const EXTMEM_EMS_OWNER: u32 = 2;
/// Downward-growing DPMI `0800h` physical-mapping cursor (`u32`, 0 → `PHYS_MAP_TOP`).
pub const DLL_PHYS_NEXT_ADDR: u32 = DOS_DLL_DATA_BASE + 0x7C00;
/// DPMI `0800h` physical-mapping table (`0xBF80_7C10..0xBF80_7E8F`):
/// 32 slots × 20 bytes: `[physical_page_base, returned_linear, virtual_page_base, page_count, owner]`.
pub const DLL_PHYS_MAP_ADDR: u32 = DOS_DLL_DATA_BASE + 0x7C10;
pub const MAX_PHYS_MAPPINGS: usize = 32;
pub const PHYS_MAP_TOP: u32 = 0xB000_0000;
pub const PHYS_MAP_FLOOR: u32 = 0xA000_0000;
/// DPMI `0303h`/`0304h` real-mode callback table (`0xBF80_7EA0..0xBF80_7F9F`):
/// 16 slots × 16 bytes: `[pm_eip: u32, rm_struct_off: u32, pm_cs: u16, rm_struct_sel: u16, active: u16, _pad: u16]`.
pub const DLL_CB_TABLE_ADDR: u32 = DOS_DLL_DATA_BASE + 0x7EA0;
pub const MAX_CALLBACKS: usize = 16;
/// Active nested RM callback depth (`0..8`, `u32`).
pub const DLL_CB_DEPTH_ADDR: u32 = DOS_DLL_DATA_BASE + 0x7FA0;
/// LIFO stack of active RM callback frames (`0xBF80_7FA8..0xBF80_7FE7`):
/// 8 slots × 8 bytes: `[rm_struct_off: u32, rm_struct_sel: u16, _pad: u16]`.
pub const DLL_CB_STACK_ADDR: u32 = DOS_DLL_DATA_BASE + 0x7FA8;

/// Ring-3 fast-file table in `DOS.DLL` private RW state (`0xBF80_0100..0xBF80_02FF`).
/// 32 handles × 16 bytes: `[base_va: u32, size: u32, pos: u32, flags: u32]`.
pub const FAST_FILE_TABLE: u32 = DOS_DLL_DATA_BASE + 0x100;
pub const FAST_FILE_MAP_BASE: u32 = 0xB800_0000;
pub const FAST_FILE_SLOT_SPAN: u32 = 0x0010_0000; // 1 MiB per handle
pub const FAST_FILE_MAX: u32 = 32;

/// Drive mount prefix table (`0xBF80_0300..0xBF80_08FF`): 12 drives × 128 bytes.
/// Each slot: `[len: u8, flags: u8, prefix: [u8; 126]]` (no trailing slash).
pub const DLL_DRIVE_PREFIXES_ADDR: u32 = DOS_DLL_DATA_BASE + 0x300;
pub const DLL_DRIVE_COUNT: usize = 12;
pub const DLL_DRIVE_PREFIX_STRIDE: u32 = 128;
pub const DLL_DRIVE_FLAG_VALID: u8 = 1 << 0;
pub const DLL_DRIVE_FLAG_REMOVABLE: u8 = 1 << 1;
pub const DLL_DRIVE_FLAG_REMOTE: u8 = 1 << 2;
pub const DLL_DRIVE_FLAG_IMMUTABLE: u8 = 1 << 3;

/// Per-drive DOS CWD table (`0xBF80_0900..0xBF80_0BFF`): 12 drives × 64 bytes.
/// Each slot: ASCIIZ uppercase backslash path without drive or leading/trailing `\`.
pub const DLL_DRIVE_CWDS_ADDR: u32 = DOS_DLL_DATA_BASE + 0x900;
pub const DLL_DRIVE_CWD_STRIDE: u32 = 64;
/// DPMI processor exception handler tables (`0xBF80_0C00..0xBF80_0EFF`, 768 bytes):
/// 3 tables × 32 vectors × 8 bytes `[off: u32, sel: u16, _pad: u16]`.
pub const DLL_EXC_VECTORS_ADDR: u32 = DOS_DLL_DATA_BASE + 0x0C00;
pub const DLL_PM_EXC_VECTORS_ADDR: u32 = DOS_DLL_DATA_BASE + 0x0D00;
pub const DLL_RM_EXC_VECTORS_ADDR: u32 = DOS_DLL_DATA_BASE + 0x0E00;
pub const DLL_EXC_TABLES_SIZE: usize = 3 * 32 * 8;
/// Ring-0 ↔ Ring-3 exception handoff context (`0xBF80_0F00..0xBF80_0FFF`).
pub const DLL_EXC_CTX_ADDR: u32 = DOS_DLL_DATA_BASE + 0x0F00;

/// Fixed `LowMem` DOS system-table addresses (`0x0D80..0x1760`, initialized by `DOS.DLL`).
pub const LOWMEM_DOS_DATA_BASE: u32 = 0x0D80;
pub const LOWMEM_BOOT_PSP_ADDR: u32 = LOWMEM_DOS_DATA_BASE;            // 0x0D80 (256 B)
pub const LOWMEM_BOOT_PSP_SEG: u16 = (LOWMEM_BOOT_PSP_ADDR >> 4) as u16; // 0x00D8
pub const LOWMEM_INDOS_FLAG_ADDR: u32 = LOWMEM_BOOT_PSP_ADDR + 0xFE;   // 0x0E7E
pub const LOWMEM_FIRST_MCB_ADDR: u32 = LOWMEM_BOOT_PSP_ADDR + 256;     // 0x0E80 (2 B)
pub const LOWMEM_LOL_ADDR: u32 = LOWMEM_FIRST_MCB_ADDR + 2;            // 0x0E82 (64 B)
pub const LOWMEM_SFT_ADDR: u32 = LOWMEM_LOL_ADDR + 64;                 // 0x0EC2 (1186 B)
pub const LOWMEM_CDS_ADDR: u32 = LOWMEM_SFT_ADDR + 6 + 20 * 59;        // 0x1364 (972 B)
pub const LOWMEM_CDROM_HDR_ADDR: u32 = LOWMEM_CDS_ADDR + 12 * 81;      // 0x1730 (22 B)
pub const LOWMEM_ALLOC_MEDIA_ADDR: u32 = LOWMEM_CDROM_HDR_ADDR + 22;   // 0x1746 (26 B)
pub const LOWMEM_CDROM_RETF_ADDR: u32 = LOWMEM_ALLOC_MEDIA_ADDR + 26;  // 0x1760 (1 B)
/// 16-byte IPX ESR real-mode callback handoff block (`0x1770..0x177F`).
pub const LOWMEM_IPX_ESR_ADDR: u32 = LOWMEM_DOS_DATA_BASE + 0x09F0;    // 0x1770 (16 B)
/// 48-byte VM86 trap-resume handoff block (`0x1780..0x17AF`), read by `rm_resume_vm86`.
pub const LOWMEM_VM86_RESUME_ADDR: u32 = LOWMEM_DOS_DATA_BASE + 0x0A00; // 0x1780 (48 B)
pub const LOWMEM_DOS_DATA_SIZE: usize = 0x0A00;
/// Ring-3 IPX driver state (`0xBF80_8000..0xBF80_AFFF`, 12 KiB).
pub const DLL_IPX_STATE_ADDR: u32 = DOS_DLL_DATA_BASE + 0x8000;
/// Ring-3 LDT read shadow cache (`0xBF80_B000..0xBF81_B7FF`):
/// - `SHADOW`: 8192 × 8 B descriptors (64 KiB)
/// - `ALLOC`: 256 × 4 B allocated bitmap (1 KiB)
/// - `VALID`: 256 × 4 B cache-valid bitmap (1 KiB; zeroed on EXEC / exec_return)
pub const DLL_LDT_SHADOW_ADDR: u32 = DOS_DLL_DATA_BASE + 0xB000;
pub const DLL_LDT_ALLOC_ADDR: u32 = DOS_DLL_DATA_BASE + 0x1B000;
pub const DLL_LDT_VALID_ADDR: u32 = DOS_DLL_DATA_BASE + 0x1B400;
/// Ring-3 IRQ delivery / continuation-resume entry offset in `DOS.DLL` (`0xBF00_0FD0`).
pub const DLL_IRQ_ENTRY_OFF: u32 = 0x0FD0;
/// Ring-3 direct `#PF` planar VGA handler entry offset in `DOS.DLL` (`0xBF00_0FE0`).
pub const DLL_USER_PF_ENTRY_OFF: u32 = 0x0FE0;
/// Ring-0 ↔ Ring-3 direct `#PF` context (`0xBF81_D900..0xBF81_D9FF`).
pub const DLL_USER_PF_CTX_ADDR: u32 = DOS_DLL_DATA_BASE + 0x1D900;
/// Dedicated Ring-3 stack top for direct `#PF` handler (`0xBF81_F000`, disjoint from `DLL_SP_ADDR`).
pub const DLL_USER_PF_STACK_TOP: u32 = DOS_DLL_DATA_BASE + 0x1F000;
/// Shared PM/RM locked-stack & continuation table (`0xBF81_F800..0xBF81_FD97`, 1432 B).
pub const DLL_LOCKED_STACK_ADDR: u32 = DOS_DLL_DATA_BASE + 0x1F800;
/// Ring-0 ↔ Ring-3 IRQ delivery context (`0xBF81_FE00..0xBF81_FFFF`, 512 B).
pub const DLL_IRQ_CTX_ADDR: u32 = DOS_DLL_DATA_BASE + 0x1FE00;
/// Ring-3 PC chipset state (`PcChipset`, 4 KiB aligned at `0xBF82_0000..0xBF82_0FFF`).
pub const DLL_CHIPSET_ADDR: u32 = DOS_DLL_DATA_BASE + 0x20000;
/// Ring-0 → Ring-3 hardware event ring (`0xBF82_1000..0xBF82_1107`, 264 B).
pub const DLL_EVENT_RING_ADDR: u32 = DOS_DLL_DATA_BASE + 0x21000;
/// Fallback monotonic `now_ns` (`u64`) written by Ring 0 when `tsc_ns_mult == 0`
/// and before entering `op == 3` (`0xBF82_1110..0xBF82_1117`).
pub const DLL_FALLBACK_NOW_ADDR: u32 = DOS_DLL_DATA_BASE + 0x21110;
/// Non-zero when a physical Sound Blaster card is present (`u8` at `0xBF82_1118`).
pub const DLL_SB_HW_PRESENT_ADDR: u32 = DOS_DLL_DATA_BASE + 0x21118;
/// Non-zero when Ring 0 deferred an IRQ/timer while executing inside `DOS.DLL`
/// (`u8` at `0xBF82_1119`). Checked by `resume_user_frame` before returning to guest.
pub const DLL_IRQ_DEFERRED_ADDR: u32 = DOS_DLL_DATA_BASE + 0x21119;
/// Dedicated Ring-3 stack top for IRQ delivery (`0xBF82_6000`, 16 KiB `0xBF82_2000..0xBF82_5FFF`).
pub const DLL_IRQ_STACK_TOP: u32 = DOS_DLL_DATA_BASE + 0x26000;

pub const USER_EVENT_RING_CAP: usize = 32;
pub const USER_EV_KEY: u8 = 1;
pub const USER_EV_HW_IRQ_RAISE: u8 = 2;
pub const USER_EV_HW_IRQ_CLEAR: u8 = 3;
pub const USER_EV_TICK: u8 = 4;
pub const USER_EV_VIP: u8 = 5;
pub const USER_EV_PIC_SYNC: u8 = 6;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct UserEventRing {
    pub head: u32,
    pub tail: u32,
    pub entries: [u64; USER_EVENT_RING_CAP],
}

impl UserEventRing {
    pub const fn new() -> Self {
        Self {
            head: 0,
            tail: 0,
            entries: [0; USER_EVENT_RING_CAP],
        }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.head == self.tail
    }

    #[inline]
    pub fn push(&mut self, kind: u8, payload: u32) -> bool {
        let next = (self.tail + 1) % (USER_EVENT_RING_CAP as u32);
        if next == self.head {
            return false;
        }
        self.entries[self.tail as usize] = u64::from(kind) | (u64::from(payload) << 8);
        self.tail = next;
        true
    }

    #[inline]
    pub fn pop(&mut self) -> Option<(u8, u32)> {
        if self.head == self.tail {
            return None;
        }
        let raw = self.entries[self.head as usize];
        self.head = (self.head + 1) % (USER_EVENT_RING_CAP as u32);
        Some(((raw & 0xFF) as u8, (raw >> 8) as u32))
    }
}

const _: () = assert!(core::mem::size_of::<UserEventRing>() == 264);

/// Stack cursors for unfinished host-mediated PM and RM entries.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct StackCursors {
    pub pm_sp: u32,
    pub rm_sp: u32,
    pub pm_ss: u16,
    pub rm_ss: u16,
    pub pm_active: u8,
    pub rm_active: u8,
    pub _pad: [u8; 2],
}

impl StackCursors {
    #[inline]
    pub const fn pm(&self) -> Option<(u16, u32)> {
        if self.pm_active != 0 { Some((self.pm_ss, self.pm_sp)) } else { None }
    }

    #[inline]
    pub const fn rm(&self) -> Option<(u16, u32)> {
        if self.rm_active != 0 { Some((self.rm_ss, self.rm_sp)) } else { None }
    }

    #[inline]
    pub fn set_pm(&mut self, v: Option<(u16, u32)>) {
        match v {
            Some((ss, sp)) => { self.pm_ss = ss; self.pm_sp = sp; self.pm_active = 1; }
            None => { self.pm_ss = 0; self.pm_sp = 0; self.pm_active = 0; }
        }
    }

    #[inline]
    pub fn set_rm(&mut self, v: Option<(u16, u32)>) {
        match v {
            Some((ss, sp)) => { self.rm_ss = ss; self.rm_sp = sp; self.rm_active = 1; }
            None => { self.rm_ss = 0; self.rm_sp = 0; self.rm_active = 0; }
        }
    }

    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.pm_active == 0 && self.rm_active == 0
    }
}

/// Saved crossing frame for `LockedStackState` (mirrors `arch_abi::Frame64` + data segs).
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct HostContinuation {
    pub rip: u64,
    pub cs: u64,
    pub rflags: u64,
    pub rsp: u64,
    pub ss: u64,
    pub segments: [u64; 4],
    pub stacks: StackCursors,
}

pub const MAX_CONTINUATIONS: usize = 16;

/// Fixed-size `#[repr(C)]` PM/RM locked-stack & continuation state living at
/// `DLL_LOCKED_STACK_ADDR` in `DOS.DLL` data (shared between Ring 3 and Ring 0).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SharedLockedStack {
    pub stacks: StackCursors,
    pub depth: u32,
    pub pm_fresh_sp: u32,
    pub rm_fresh_seg: u16,
    pub rm_fresh_sp: u16,
    pub _pad: u32,
    pub continuations: [HostContinuation; MAX_CONTINUATIONS],
}

impl SharedLockedStack {
    pub const fn new() -> Self {
        Self::new_with_stacks(0, 0, 0)
    }

    pub const fn new_with_stacks(pm_fresh_sp: u32, rm_fresh_seg: u16, rm_fresh_sp: u16) -> Self {
        Self {
            stacks: StackCursors {
                pm_sp: 0, rm_sp: 0, pm_ss: 0, rm_ss: 0,
                pm_active: 0, rm_active: 0, _pad: [0; 2],
            },
            depth: 0,
            pm_fresh_sp,
            rm_fresh_seg,
            rm_fresh_sp,
            _pad: 0,
            continuations: [HostContinuation {
                rip: 0, cs: 0, rflags: 0, rsp: 0, ss: 0,
                segments: [0; 4],
                stacks: StackCursors {
                    pm_sp: 0, rm_sp: 0, pm_ss: 0, rm_ss: 0,
                    pm_active: 0, rm_active: 0, _pad: [0; 2],
                },
            }; MAX_CONTINUATIONS],
        }
    }

    #[inline]
    pub fn push(&mut self, c: HostContinuation) {
        let idx = self.depth as usize;
        assert!(idx < MAX_CONTINUATIONS, "LockedStackState overflow");
        self.continuations[idx] = c;
        self.depth += 1;
    }

    #[inline]
    pub fn pop(&mut self) -> HostContinuation {
        assert!(self.depth > 0, "LockedStackState underflow");
        self.depth -= 1;
        self.continuations[self.depth as usize]
    }
}

const _: () = assert!(core::mem::size_of::<SharedLockedStack>() <= 0x600);
/// Userspace 256 KiB VGA planar VRAM (`0xBFF0_0000..0xBFF3_FFFF`),
/// `planar::Registers` page (`0xBFF4_0000..0xBFF4_0FFF`), and read-only
/// calibrated TSC clock page (`0xBFF4_1000..0xBFF4_1FFF`).
pub const VGA_USER_VRAM_BASE: u32 = 0xBFF0_0000;
pub const VGA_USER_REGS_BASE: u32 = 0xBFF4_0000;
pub const DOS_CLOCK_PAGE_BASE: u32 = 0xBFF4_1000;

/// Read-only calibrated monotonic TSC clock parameters exposed to `DOS.DLL`.
/// `now_ns = mul_u64_u64_shr32(rdtsc().wrapping_sub(tsc_epoch), tsc_ns_mult)`.
/// `tsc_ns_mult == 0` means no stable user TSC clock is available.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct DosClockPage {
    pub tsc_epoch: u64,
    pub tsc_ns_mult: u64,
}
/// Ring-3 burst interpreter entry offset in `DOS.DLL` (`0xBF00_0FF0`).
pub const DLL_BURST_ENTRY_OFF: u32 = 0x0FF0;
/// Ring-0 ↔ Ring-3 burst interpreter context (`0xBF81_B800..0xBF81_B8FF`).
pub const DLL_BURST_CTX_ADDR: u32 = DOS_DLL_DATA_BASE + 0x1B800;
/// Ring-3 burst interpreter output batch buffer (`0xBF81_B900..0xBF81_D8FF`, 2048 × 4 B = 8 KiB).
pub const DLL_BURST_BUF_ADDR: u32 = DOS_DLL_DATA_BASE + 0x1B900;
pub const DLL_BURST_MAX_OPS: usize = 2048;
pub const BURST_MODE_IO: u32 = 1;
pub const BURST_MODE_PLANAR: u32 = 2;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct BurstCtx {
    pub eax: u32,
    pub ebx: u32,
    pub ecx: u32,
    pub edx: u32,
    pub esi: u32,
    pub edi: u32,
    pub ebp: u32,
    pub esp: u32,
    pub eip: u32,
    pub eflags: u32,
    pub cs: u16,
    pub ss: u16,
    pub ds: u16,
    pub es: u16,
    pub fs: u16,
    pub gs: u16,
    pub mode: u32,
    pub gus_base: u16,
    pub _pad: u16,
    pub aperture_start: u32,
    pub aperture_end: u32,
    pub count: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct BurstOp {
    pub target: u16,
    pub value: u8,
    pub _pad: u8,
}


/// Protected-mode interrupt vector table (`256 * 8 = 2 KiB`) in private
/// `DOS.DLL` data memory (`0xBF81_F000..0xBF81_F7FF`), isolated from guest
/// conventional memory (`0x0500..0x0CFF`, where DOS/BIOS/games keep scratch data).
pub const PM_VECTORS: u32 = DOS_DLL_DATA_BASE + 0x1F000;
/// Fixed `LowMem` addresses (linear `< 0x1000`, accessed directly in `USER_DS`).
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
pub const DLL_WIN16_ENTRY_OFF: u32 = 0x0858;
pub const DLL_CB_ENTRY_OFF: u16 = 0x0860;
pub const DLL_CB_RET_OFF: u16 = 0x0868;
pub const DLL_EXC_ENTRY_OFF: u16 = 0x0870;
pub const DLL_EXC_RET_V09_OFF: u16 = 0x0878;
pub const DLL_EXC_RET_V10_OFF: u16 = 0x0880;
pub const DLL_BOOT_ENTRY_OFF: u32 = 0x0888;

/// Temporary boot-handoff virtual addresses (unmapped by `DOS.DLL` via `SYS_MUNMAP`
/// after loading the initial `.COM` or MZ `.EXE` into conventional memory).
pub const DOS_BOOT_IMAGE_BASE: u32 = 0x5000_0000;
pub const DOS_BOOT_META_BASE: u32 = 0x5040_0000;
pub const DOS_ENV_PARAS: u16 = 32; // 512 bytes (DOS 5 typical /E:512)

/// Fixed constants for the 16-bit BIOS ROM (`0xF000` / `ROM_SEL`).
/// All handler offsets (`ROM_BIOS_*`, `ROM_VM86_*`, etc.) are auto-generated
/// from wlink's `.map` file in `bios_syms.rs`.
pub const ROM_SEG: u16 = 0xF000;
pub const ROM_CB_STRIDE: u16 = 8;
pub const ROM_VEC_OFF: u16 = 0xFE70;
pub const ROM_CTRL_PMDOS_INT10_OFF: u32 = 0xFF8A;
pub const DLL_CHAIN_INT21_OFF: u32 = 0x0830;

/// Branchless Gregorian Y/M/D → days since 1970-01-01.
pub fn epoch_days(year: u32, month: u32, day: u32) -> u32 {
    const YEAR_BASE: u32 = 4800;
    let month_adjusted = month.wrapping_sub(3);
    let carry = u32::from(month_adjusted > month);
    let adjusted_year = year + YEAR_BASE - carry;
    let month_days = ((month_adjusted + carry * 12) * 62_719 + 769) >> 11;
    let leap_days = adjusted_year / 4 - adjusted_year / 100 + adjusted_year / 400;
    adjusted_year * 365 + leap_days + month_days + day - 1 - 2_472_632
}

/// Convert local Unix seconds to `(year, month 1..=12, day 1..=31, dow 0=Sun..6=Sat)`.
pub fn unix_to_dos_date(secs: u32) -> (u16, u8, u8, u8) {
    let days = (secs / 86_400) as i64;
    let dow = ((days + 4).rem_euclid(7)) as u8;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u32;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let mut y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u8;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u8;
    if m <= 2 {
        y += 1;
    }
    (y as u16, m, d, dow)
}

/// Local Unix epoch seconds → packed DOS `(time, date)` (1980-01-01..=2107-12-31).
pub fn local_unix_to_dos_datetime(local: u32) -> (u16, u16) {
    const DOS_EPOCH: u32 = 315_532_800; // 1980-01-01T00:00:00
    if local < DOS_EPOCH {
        return (0, 0);
    }
    let (year, month, day, _) = unix_to_dos_date(local);
    if !(1980..=2107).contains(&year) {
        return (0, 0);
    }
    let secs = local % 86_400;
    let dos_date = ((year as u32 - 1980) << 9) | ((month as u32) << 5) | (day as u32);
    let dos_time = ((secs / 3600) << 11) | (((secs % 3600) / 60) << 5) | ((secs % 60) / 2);
    (dos_time as u16, dos_date as u16)
}

/// Packed DOS `(time, date)` → local Unix epoch seconds (None if invalid).
pub fn dos_datetime_to_local_unix(time: u16, date: u16) -> Option<u32> {
    let year = 1980u32 + ((date >> 9) & 0x7F) as u32;
    let month = ((date >> 5) & 0x0F) as u32;
    let day = (date & 0x1F) as u32;
    let hour = ((time >> 11) & 0x1F) as u32;
    let minute = ((time >> 5) & 0x3F) as u32;
    let second = ((time & 0x1F) as u32) * 2;
    if month == 0 || month > 12 || day == 0 || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    const MONTH_DAYS: [u32; 12] = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    let max_day = MONTH_DAYS[(month - 1) as usize] + u32::from(month == 2 && leap);
    if day > max_day {
        return None;
    }
    epoch_days(year, month, day)
        .checked_mul(86_400)?
        .checked_add(hour * 3600 + minute * 60 + second)
}
