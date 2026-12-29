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

/// The kernel display driver, called by `DOS.DLL` while the process owns the
/// physical display. `DOS.DLL` owns the VGA/VBE registers; each operation
/// asks the driver to program the hardware and reports success (0) or
/// failure (negative). Args: operation, then its operands.
pub const SYS_DISPLAY: u32 = 322;
/// Generic PCM audio stream syscall (`op` in EBX, args in ECX/EDX/ESI/EDI).
/// Op 0 with `user_va != 0` negotiates a zero-copy `SharedPages` SPSC ring mapped
/// at `user_va` (`PCM_RING_PAGES` pages: 1 header page + `PCM_RING_FRAMES` stereo i16 frames).
pub const SYS_PCM: u32 = 323;
/// Generic per-thread CPU duty-cycle limit (`ebx = percent`, `1..=100`, or `0` for unlimited).
pub const SYS_SET_CPU_LIMIT: u32 = 324;
/// Total 4 KiB pages in a negotiated shared PCM ring (1 header + 16 sample pages = 68 KiB).
pub const PCM_RING_PAGES: usize = 17;
/// Power-of-two capacity in stereo `i16` frames (16 * 4096 / 4 = 16,384 frames ≈ 371 ms @ 44.1 kHz).
pub const PCM_RING_FRAMES: u32 = 16_384;
/// Byte offset of the stereo `i16` sample ring inside the mapped shared PCM region.
pub const PCM_RING_DATA_OFF: usize = 4096;
/// Ring-3 virtual address where `DOS.DLL` maps its negotiated shared PCM ring.
pub const DOS_PCM_RING_VA: u32 = 0xBFE0_0000;
/// Ring-3 virtual address where `DOS.DLL` maps the read-only boot GM MIDI ROM.
pub const DOS_MIDI_ROM_VA: u32 = 0xBF40_0000;
/// Set VBE mode request (or legacy mode number) `a2`.
pub const DISPLAY_SET_MODE: u32 = 0;
/// Map 64 KiB bank `a2` at the A000h window.
pub const DISPLAY_SET_WINDOW: u32 = 1;
/// Program a logical scan line of `a2` bytes; returns the pitch programmed.
pub const DISPLAY_SET_SCAN_LINE: u32 = 2;
/// Scan out from pixel `a2`, line `a3`; `a4` = wait for vertical retrace.
pub const DISPLAY_SET_START: u32 = 3;
/// Load the DAC from the process's register page.
pub const DISPLAY_LOAD_PALETTE: u32 = 4;
/// Publish the native mode catalogue into `DosDllData::native_vbe_modes`.
pub const DISPLAY_QUERY_MODES: u32 = 5;
/// Map a 2 MiB `UserToKernel` RGB framebuffer surface at `DOS_SURFACE_VA` and
/// write its `PixelFormat` (`[bpp, r_pos, r_sz, g_pos, g_sz, b_pos, b_sz]`)
/// into `IPC_VA[0..7]`.
pub const DISPLAY_SURFACE_MAP: u32 = 6;
/// Present the `UserToKernel` surface at `DOS_SURFACE_VA` (`arg1 = width`,
/// `arg2 = height`; `0, 0` releases the surface back to VGA).
pub const DISPLAY_SURFACE_PRESENT: u32 = 7;
/// Select DOS codepage `id` (`arg1`) and install its VGA font into video RAM.
pub const DISPLAY_SET_CODEPAGE: u32 = 8;
/// Write initial DOS/Win16 configuration (LowMem addresses, framebuffer max
/// geometry, locale/upcase table, DFS drive mounts/CWDs, Win16 PSP) into `IPC_VA[0..0x9A0]`.
pub const DISPLAY_GET_DOS_INIT: u32 = 9;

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

/// Shared 32-bit Ring-3 DOS personality PE DLL (`RETROOS/DOS.DLL`).
/// PE headers live at `DOS_DLL_IMAGE_BASE` (`0xBF00_0000`); `.text` (starting
/// with page-0 stubs and `DosDllHeader`) starts at `RVA 0x1000` (`DOS_DLL_BASE`).
pub const DOS_DLL_IMAGE_BASE: u32 = 0xBF00_0000;
pub const DOS_DLL_BASE: u32 = 0xBF00_1000;
/// Offset of `DosDllHeader` inside `DOS.DLL`'s RO segment (`0xBF00_0F00`).
pub const DLL_HEADER_OFF: u32 = 0x0F00;
pub const DLL_HEADER_MAGIC: u32 = 0x534F_4452; // "RDOS"

/// Linker-populated export table embedded in `DOS.DLL` at `DOS_DLL_BASE + DLL_HEADER_OFF`.
/// Eliminates all hardcoded data/stack virtual addresses between kernel and `DOS.DLL`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct DosDllHeader {
    pub magic: u32,
    pub irq_stack_top: u32,
    pub main_stack_top: u32,
    pub main_stack_bottom: u32,
    pub data: u32,
    pub irq_ctx: u32,
    pub exc_ctx: u32,
    pub pm_vectors: u32,
    pub trap_entry: u32,
    pub trap_stack_page: u32,
    pub ipc_page: u32,
}
// `rm_bridge.asm` hard-codes the address of `data` (`DLL_HEADER_DATA_ADDR`).
const _: () = assert!(core::mem::offset_of!(DosDllHeader, data) == 0x10);

/// All per-process kernel↔`DOS.DLL` shared state, laid out by Rust/lld in `.bss`.
/// `sp` is guaranteed at offset 0 so `DOS.DLL` inline asm can reference `sym DOS_DATA` directly.
#[repr(C, align(8))]
pub struct DosDllData {
    pub sp: u32,
    pub cdrom_header: u32,
    pub indos_flag: u32,
    pub lol: u32,
    pub dta: u32,
    pub alloc_media: u32,
    pub dpmi_owner: u32,
    pub dpmi_mem_start: u32,
    pub dpmi_exc_depth: u32,
    pub dpmi_saved_rm_psp: u16,
    pub dpmi_saved_rm_env: u16,
    pub dpmi_env_ldt_idx: u16,
    pub current_psp: u16,
    pub alloc_strategy: u16,
    pub last_error: u16,
    pub country_id: u16,
    pub codepage: u16,
    pub oem_codepage: u16,
    pub exec_child_psp: u16,
    pub current_drive: u8,
    pub last_drive: u8,
    pub win16_mode: u8,
    pub has_exec_parent: u8,
    pub dpmi_active: u8,
    pub dpmi_client_use32: u8,
    pub keyboard_layout: u8,
    pub video_static_info: u32,
    pub vbe_mode_list: u32,
    pub vbe_window_ptr: u32,
    pub vram_max_bytes: u32,
    pub fb_max_width: u16,
    pub fb_max_height: u16,
    pub upcase_hi: [u8; 128],
    pub psp_cache: [u8; DLL_PSP_CACHE_SLOTS * 4],
    pub fast_file_table: [u8; (FAST_FILE_MAX as usize) * 16],
    pub drive_prefixes: [u8; DLL_DRIVE_COUNT * (DLL_DRIVE_PREFIX_STRIDE as usize)],
    pub drive_cwds: [u8; DLL_DRIVE_COUNT * (DLL_DRIVE_CWD_STRIDE as usize)],
    /// Contiguous 3 × 32 × 8 B DPMI exception tables (`exc`, `pm_exc`, `rm_exc`)
    /// so EXEC can snapshot/restore all three in a single `DLL_EXC_TABLES_SIZE` copy.
    pub exc_vectors: [u8; 32 * 8],
    pub pm_exc_vectors: [u8; 32 * 8],
    pub rm_exc_vectors: [u8; 32 * 8],
    pub cb_table: [u8; MAX_CALLBACKS * 16],
    pub phys_map: [u8; MAX_PHYS_MAPPINGS * 20],
    pub extmem: [u8; 0x3C00],
    pub ldt_valid: [u32; 256],
    pub locked_stack: SharedLockedStack,
    /// Native display mode catalogue, filled by `DISPLAY_QUERY_MODES`.
    pub native_vbe_count: u32,
    pub native_vbe_modes: [VbeModeDesc; VBE_MODE_LIST_CAPACITY - 1],
}

const _: () = assert!(core::mem::offset_of!(DosDllData, sp) == 0);
const _: () = assert!(
    core::mem::offset_of!(DosDllData, pm_exc_vectors)
        == core::mem::offset_of!(DosDllData, exc_vectors) + 32 * 8
);
const _: () = assert!(
    core::mem::offset_of!(DosDllData, rm_exc_vectors)
        == core::mem::offset_of!(DosDllData, pm_exc_vectors) + 32 * 8
);

/// Pending second byte (scancode) of an extended DOS console key (`0` = none).
/// Placed in `LowMem` (`0x0D0E`) so both 16-bit `BIOS.ROM` and 32-bit `DOS.DLL`
/// can access it directly without trapping.
pub const DLL_PENDING_CHAR_ADDR: u32 = 0x0D0E;
pub const DLL_PSP_CACHE_SLOTS: usize = 16;
pub const DLL_SEARCH_SLOTS: usize = 8;
pub const DLL_SEARCH_SLOT_STRIDE: u32 = 288;
pub const DLL_LFN_SEARCH_SLOTS: usize = 8;
pub const DLL_LFN_SEARCH_SLOT_STRIDE: u32 = 576;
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
pub const EXTMEM_MAX_BLOCKS: usize = 512;
pub const EXTMEM_GENERAL_BASE: u32 = 0x0050_0000;
pub const EXTMEM_GENERAL_LIMIT: u32 = 0x4000_0000;
pub const EXTMEM_XMS_OWNER: u32 = 1;
pub const EXTMEM_EMS_OWNER: u32 = 2;
pub const MAX_PHYS_MAPPINGS: usize = 32;
pub const PHYS_MAP_TOP: u32 = 0xB000_0000;
pub const PHYS_MAP_FLOOR: u32 = 0xA000_0000;
pub const MAX_CALLBACKS: usize = 16;

pub const FAST_FILE_MAP_BASE: u32 = 0xB800_0000;
pub const FAST_FILE_SLOT_SPAN: u32 = 0x0010_0000; // 1 MiB per handle
pub const FAST_FILE_MAX: u32 = 32;

pub const DLL_DRIVE_COUNT: usize = 12;
pub const DLL_DRIVE_PREFIX_STRIDE: u32 = 128;
pub const DLL_DRIVE_FLAG_VALID: u8 = 1 << 0;
pub const DLL_DRIVE_FLAG_REMOVABLE: u8 = 1 << 1;
pub const DLL_DRIVE_FLAG_REMOTE: u8 = 1 << 2;
pub const DLL_DRIVE_FLAG_IMMUTABLE: u8 = 1 << 3;

pub const DLL_DRIVE_CWD_STRIDE: u32 = 64;
pub const DLL_EXC_TABLES_SIZE: usize = 3 * 32 * 8;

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
pub const LOWMEM_DDPT_ADDR: u32 = LOWMEM_CDROM_RETF_ADDR + 1;          // 0x1761 (11 B)
/// 16-byte IPX ESR real-mode callback handoff block (`0x1770..0x177F`).
pub const LOWMEM_IPX_ESR_ADDR: u32 = LOWMEM_DOS_DATA_BASE + 0x09F0;    // 0x1770 (16 B)
/// Private re-entrant `SS=0` stack for `rm_to_dll_16` (`0x1800..0x1A00`, 512 B)
/// so VM86 software interrupts (`INT 21h`, `INT 13h`, etc.) never push a 44-byte
/// `TrapFrame16` onto a guest with a tiny stack (e.g. `SP=0x30` in `WINGS.COM`/`DASHC.PES`).
pub const LOWMEM_VM86_SP_ADDR: u32 = LOWMEM_DOS_DATA_BASE + 0x0A30;     // 0x17B0 (2 B)
pub const LOWMEM_VM86_STACK_TOP: u32 = LOWMEM_DOS_DATA_BASE + 0x0C80;   // 0x1A00
pub const LOWMEM_DOS_DATA_SIZE: usize = 0x0C80;
/// Ring-3 IRQ delivery / continuation-resume entry offset in `DOS.DLL` (`0xBF00_0FD0`).
pub const DLL_IRQ_ENTRY_OFF: u32 = 0x0FD0;

/// `Regs::cr2` base of a `#GP` the ring-3 handler (`gp.rs`) declines to the
/// kernel; the low bits name the event. Below the port encodings
/// (`0xFFFE_0000` IN, `0xFFFF_0000` OUT) and above every faulting address the
/// user-trap path reflects.
pub const USER_TRAP_GP_EVENT: u32 = 0xFFFD_0000;
/// A real `#GP` (EIP on the instruction): the kernel's DPMI fault path.
pub const USER_TRAP_GP_FAULT: u32 = 0;
/// `HLT` (EIP advanced).
pub const USER_TRAP_GP_HLT: u32 = 1;
/// `INS` / `OUTS` (EIP advanced). `Regs::err_code` = size | rep << 8 | addr32 << 9.
pub const USER_TRAP_GP_INS: u32 = 2;
pub const USER_TRAP_GP_OUTS: u32 = 3;
/// VM86 `INT 31h` (IVT[31h] = [`ROM_INT31_OFF`]), EIP at its `retf 2`;
/// `Regs::err_code` = n.
pub const USER_TRAP_GP_SOFTINT: u32 = 4;
/// Unhandled exception (vector in `Regs::int_num`, error code in `Regs::err_code`,
/// faulting address in syscall arg2 `rcx` for `#PF`).
pub const USER_TRAP_GP_EXCEPTION: u32 = 5;

pub const USER_EVENT_RING_CAP: usize = 32;
pub const USER_EV_KEY: u8 = 1;
pub const USER_EV_HW_IRQ_RAISE: u8 = 2;
pub const USER_EV_HW_IRQ_CLEAR: u8 = 3;
pub const USER_EV_TICK: u8 = 4;
pub const USER_EV_VIP: u8 = 5;
pub const USER_EV_PIC_SYNC: u8 = 6;
pub const USER_EV_MOUSE: u8 = 7;

#[repr(C, align(8))]
#[derive(Clone, Copy, bytemuck::Pod, bytemuck::Zeroable)]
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
    pub fn push64(&mut self, kind: u8, payload: u64) -> bool {
        let next = (self.tail + 1) % (USER_EVENT_RING_CAP as u32);
        if next == self.head {
            return false;
        }
        self.entries[self.tail as usize] = u64::from(kind) | (payload << 8);
        self.tail = next;
        true
    }

    #[inline]
    pub fn push(&mut self, kind: u8, payload: u32) -> bool {
        self.push64(kind, u64::from(payload))
    }

    #[inline]
    pub fn pop64(&mut self) -> Option<(u8, u64)> {
        if self.head == self.tail {
            return None;
        }
        let raw = self.entries[self.head as usize];
        self.head = (self.head + 1) % (USER_EVENT_RING_CAP as u32);
        Some(((raw & 0xFF) as u8, raw >> 8))
    }

    #[inline]
    pub fn pop(&mut self) -> Option<(u8, u32)> {
        self.pop64().map(|(k, p)| (k, p as u32))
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
#[repr(C, align(8))]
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
#[repr(C, align(8))]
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
/// 2 MiB `UserToKernel` RGB framebuffer surface (`0xBD80_0000..0xBD9F_FFFF`).
pub const DOS_SURFACE_VA: u32 = 0xBD80_0000;
pub const DOS_SURFACE_PAGES: usize = 512;
/// 4 MiB anonymous RW region for Ring-3 Voodoo FB (2 MiB) + TMU (2 MiB).
pub const DOS_VOODOO_RAM_VA: u32 = 0xBE00_0000;
/// 4 MiB `SharedPages`-backed EMS pool (`0xBE40_0000..0xBE7F_FFFF`), also
/// mapped into 16 KiB windows at `0xD0000..0xE0000` via `SYS_MMAP_PHYS`.
pub const EMS_POOL_BASE: u32 = 0xBE40_0000;
pub const EMS_POOL_BYTES: u32 = 4 * 1024 * 1024;
/// Userspace 256 KiB VGA planar VRAM (`0xBFF0_0000..0xBFF3_FFFF`),
/// `planar::Registers` page (`0xBFF4_0000..0xBFF4_0FFF`), and 4 KiB
/// Bidirectional `DosRuntimePage` channel (`0xBFF4_1000..0xBFF4_1FFF`).
pub const VGA_USER_VRAM_BASE: u32 = 0xBFF0_0000;
pub const VGA_USER_REGS_BASE: u32 = 0xBFF4_0000;
pub const DOS_RUNTIME_VA: u32 = 0xBFF4_1000;

/// 4 KiB kernel→user shared channel (`DOS.DLL`).
/// Holds live Ring-1 → Ring-3 hardware state (fallback clock, display mode,
/// deferred-IRQ flag, event ring) and read-only platform capabilities.
#[repr(C, align(8))]
#[derive(Clone, Copy)]
pub struct DosRuntimePage {
    pub fallback_now: u64,
    pub tsc_epoch: u64,
    pub tsc_ns_mult: u64,
    pub irq_deferred: u8,
    pub native_vga: u8,
    pub native_sb: u8,
    pub sb_hw_present: u8,
    pub voodoo_enabled: u8,
    /// The emulated VGA's planar window (`0xA0000..0xC0000`) traps: DOS.DLL
    /// emulates its page faults.
    pub planar_vga: u8,
    /// Non-zero when this `DOS.DLL` instance serves a Win16 process.
    pub win16_mode: u8,
    pub event_ring: UserEventRing,
}
const _: () = assert!(core::mem::size_of::<DosRuntimePage>() <= 4096);
pub const SVGA_LFB_BASE: u32 = 0x4000_0000;
pub const SVGA_LFB_MAX_BYTES: u32 = 16 * 1024 * 1024;
pub const VBE_MODE_LIST_CAPACITY: usize = 64;

/// Mode-descriptor access bits.
pub const VBE_MODE_LINEAR: u8 = 1;
pub const VBE_MODE_BANKED: u8 = 2;
pub const VBE_MODE_DIRECT: u8 = 4;

/// One VBE mode as `DOS.DLL` reports it in 4F01h: geometry, apertures and
/// pixel format, nothing vendor-specific.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VbeModeDesc {
    pub number: u16,
    pub width: u16,
    pub height: u16,
    pub banked_pitch: u16,
    pub linear_pitch: u16,
    pub bpp: u8,
    /// `VBE_MODE_*` bits.
    pub flags: u8,
    pub banked_pages: u8,
    pub linear_pages: u8,
    /// (size, position) of red, green, blue and reserved, for direct colour.
    pub masks: [u8; 8],
    pub _pad: [u8; 2],
    pub framebuffer_bytes: u32,
}
const _: () = assert!(core::mem::size_of::<VbeModeDesc>() == 28);

impl VbeModeDesc {
    /// The descriptor's in-memory (little-endian, `repr(C)`) image.
    pub fn to_bytes(&self) -> [u8; 28] {
        let mut b = [0; 28];
        b[0..2].copy_from_slice(&self.number.to_le_bytes());
        b[2..4].copy_from_slice(&self.width.to_le_bytes());
        b[4..6].copy_from_slice(&self.height.to_le_bytes());
        b[6..8].copy_from_slice(&self.banked_pitch.to_le_bytes());
        b[8..10].copy_from_slice(&self.linear_pitch.to_le_bytes());
        b[10] = self.bpp;
        b[11] = self.flags;
        b[12] = self.banked_pages;
        b[13] = self.linear_pages;
        b[14..22].copy_from_slice(&self.masks);
        b[24..28].copy_from_slice(&self.framebuffer_bytes.to_le_bytes());
        b
    }

    pub fn from_bytes(b: [u8; 28]) -> Self {
        let mut masks = [0u8; 8];
        masks.copy_from_slice(&b[14..22]);
        Self {
            number: u16::from_le_bytes([b[0], b[1]]),
            width: u16::from_le_bytes([b[2], b[3]]),
            height: u16::from_le_bytes([b[4], b[5]]),
            banked_pitch: u16::from_le_bytes([b[6], b[7]]),
            linear_pitch: u16::from_le_bytes([b[8], b[9]]),
            bpp: b[10],
            flags: b[11],
            banked_pages: b[12],
            linear_pages: b[13],
            masks,
            _pad: [0; 2],
            framebuffer_bytes: u32::from_le_bytes([b[24], b[25], b[26], b[27]]),
        }
    }
}
const _: () = assert!(core::mem::offset_of!(VbeModeDesc, masks) == 14);
const _: () = assert!(core::mem::offset_of!(VbeModeDesc, framebuffer_bytes) == 24);

/// Fixed ROM font offsets inside the 64 KiB BIOS ROM (`0xF0000..0xFFFFF`).
pub const ROM_FONT_8X8_OFF: u32 = 0xC000;
pub const ROM_FONT_8X14_OFF: u32 = 0xC800;
pub const ROM_FONT_8X16_OFF: u32 = 0xD600;


/// Fixed `LowMem` addresses (linear `< 0x1000`, accessed directly in `USER_DS`).
pub const DPMI_CLIENT_USE32: u32 = 0x0D00;
pub const DPMI_RM_SP: u32 = 0x0D02;
pub const DPMI_TOGGLE_SP: u32 = 0x0D04;
pub const DPMI_JMP_OFF: u32 = 0x0D06;
pub const DPMI_JMP_SEL: u32 = 0x0D0A;
pub const DPMI_ACTIVE_FRAME: u32 = 0x0D0C;
pub const DPMI_RAW_PM_SS: u32 = 0x0D0E;
pub const DPMI_RAW_PM_ESP: u32 = 0x0D10;
pub const DPMI_TOGGLE_STACK_TOP: u32 = 0x0D30;

/// Fixed offsets inside `USER_INT_SEL` (`DOS_DLL_BASE`, page 0 `< 0x1000`).
pub const DLL_VEC_FALLBACK_OFF: u32 = 0x0800;
pub const DLL_CHAIN_FALLBACK_OFF: u32 = 0x0804;
pub const DLL_CHAIN_TABLE_OFF: u32 = 0x0808;
pub const DLL_RETF32_OFF: u32 = 0x0838;
pub const DLL_RAW_RM_TO_PM_OFF: u16 = 0x0840;
pub const DLL_RM_CALL_DONE_OFF: u16 = 0x0848;
pub const DLL_VM86_ENTRY_OFF: u16 = 0x0850;
/// DPMI 0306h raw switch PM -> RM entry (`USER_INT_SEL`), jumped to by the client.
pub const DLL_RAW_PM_TO_RM_OFF: u16 = 0x0858;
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
pub const ROM_VEC_COUNT: u16 = 256;
/// 64 control/PMDOS/callback `int3` slots after the vector slots: the
/// kernel's ROM calls (`rm_ctrl_dispatch` / `pm_stub_dispatch`).
pub const ROM_CTRL_OFF: u16 = 0xFF70;
pub const ROM_CTRL_COUNT: u16 = 64;
pub const ROM_IRET_OFF: u16 = 0xFFB0;
/// IVT[31h] in VM86: `int3; retf 2`. DOS.DLL forwards that `int3` to the
/// kernel as `INT 31h` (COMMAND.COM's synthetic API); `retf 2` keeps the
/// flags the kernel returned.
pub const ROM_INT31_OFF: u16 = 0xFFB3;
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
