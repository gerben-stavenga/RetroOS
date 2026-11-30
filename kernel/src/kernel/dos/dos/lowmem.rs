//! DOS low-memory structures, PSP/JFT, interrupt stubs and system tables.

use crate::Regs;
use crate::kernel::dos::dfs;
use crate::kernel::dos::machine::write_u16;

// /// Prepare the VM86 IVT for a new process.
// ///
// /// The BIOS IVT at 0x0000-0x03FF is preserved from the COW copy of page 0,
// /// so BIOS handlers in ROM (0xF0000-0xFFFFF) are accessible. When a BIOS
// /// handler does I/O (IN/OUT), it traps through the IOPB to our virtual
// /// PIC/keyboard, so BIOS code works transparently.
// ///
// ── Low-memory layout ────────────────────────────────────────────────
// Single struct at LOW_MEM_BASE so field offsets propagate automatically
// when sizes change. The fake DOS internal structures (PSP, LoL, SFT, CDS)
// are typed sub-structs; the stub array and IRQ stack are byte arrays.
// `heap_start()` returns the first free paragraph past this layout — the
// initial DOS program's env arena lives there, with its PSP at +0x10.

pub(super) const LOW_MEM_BASE: u32 = 0x500;

/// Program Segment Prefix (DOS 3+, 256 bytes). Only the fields we read or
/// write are named; the rest is reserved padding so byte offsets stay stable
/// for any guest code that walks the structure directly.
///
#[repr(C, packed)]
#[derive(Clone, Copy, bytemuck::Pod, bytemuck::Zeroable)]
pub(in crate::kernel::dos) struct Psp {
    pub int_20:           [u8; 2],   // 0x00 — CD 20 (terminate)
    pub top_of_mem:       u16,        // 0x02 — segment past program (paragraphs)
    pub(super) _reserved_04:         u8,         // 0x04
    pub(super) _cpm_call:            [u8; 5],    // 0x05 — far call to CP/M dispatcher
    pub(super) _terminate_addr:      u32,        // 0x0A — INT 22h vector
    pub(super) _ctrl_break_addr:     u32,        // 0x0E — INT 23h vector
    pub(super) _critical_err:        u32,        // 0x12 — INT 24h vector
    pub parent_psp:       u16,        // 0x16 — parent PSP segment
    pub jft:              [u8; 20],   // 0x18 — inline Job File Table
    pub env_seg:          u16,        // 0x2C — environment segment (or 0)
    pub(super) _ss_sp:               u32,        // 0x2E — SS:SP at last INT 21
    pub max_files:        u16,        // 0x32 — JFT size
    pub jft_far_off:      u16,        // 0x34 — far ptr to active JFT
    pub jft_far_seg:      u16,        // 0x36
    pub(super) _reserved_38:         [u8; 0x80 - 0x38], // 0x38-0x7F
    pub cmdline_len:      u8,         // 0x80
    pub cmdline:          [u8; 127],  // 0x81-0xFF (CR-terminated)
}
const _: () = assert!(core::mem::size_of::<Psp>() == 256);
impl Psp {
    /// Linear base of the 256-byte PSP at `psp_seg` (`[psp_seg<<4 ..]`).
    #[inline]
    pub(super) fn base(psp_seg: u16) -> usize { ((psp_seg as u32) << 4) as usize }
    /// Write the whole PSP at `psp_seg`.
    pub fn store<A: crate::Core>(machine: &mut A, psp_seg: u16, psp: Self) { machine.write::<Self>((Self::base(psp_seg)) as u64, psp); }
    /// Read PSP[0x2C] (environment segment or selector).
    pub fn env_seg<A: crate::Core>(machine: &mut A, psp_seg: u16) -> u16 {
        machine.read::<u16>((Self::base(psp_seg) + core::mem::offset_of!(Self, env_seg)) as u64)
    }
    /// Linear address of the process's active Job File Table.
    pub fn jft_addr<A: crate::Core>(machine: &mut A, psp_seg: u16) -> usize {
        let base = Self::base(psp_seg);
        let off = machine.read::<u16>((base + core::mem::offset_of!(Self, jft_far_off)) as u64) as usize;
        let seg = machine.read::<u16>((base + core::mem::offset_of!(Self, jft_far_seg)) as u64) as usize;
        (seg << 4) + off
    }

    /// Current capacity of the active JFT.
    pub fn max_files<A: crate::Core>(machine: &mut A, psp_seg: u16) -> u16 {
        machine.read::<u16>((Self::base(psp_seg) + core::mem::offset_of!(Self, max_files)) as u64)
    }
}
impl Default for Psp {
    fn default() -> Self { bytemuck::Zeroable::zeroed() }
}

/// Single entry in the guest-visible PM interrupt vector table at `0x0500`.
/// Laid out as `[off: u32, sel: u16, _pad: u16]` so Ring-3 `dpmi_host` can
/// read/write `0204h`/`0205h` and dispatch PM hooks directly via `GS = LOW_MEM_SEL`.
#[repr(C, packed)]
#[derive(Clone, Copy, Default, bytemuck::Pod, bytemuck::Zeroable)]
pub(crate) struct PmVectorEntry {
    pub off: u32,
    pub sel: u16,
    pub _pad: u16,
}
const _: () = assert!(core::mem::size_of::<PmVectorEntry>() == 8);

/// Fixed kernel-owned region in conventional memory.
///
/// The *system program* (a Program — env + PSP — that stands in for
/// COMMAND.COM; its env carries the master COMSPEC/PATH, its PSP
/// self-references to terminate the parent chain), the LoL → SFT chain
/// DJGPP's fstat walks, the CDS array some programs read, and a private
/// IRQ-reflect stack so BIOS handlers don't trample the user's stack.
/// Executable trap stubs live in the read-only BIOS ROM at `0xF0000..0xFFFFF`.
#[repr(C, packed)]
pub(super) struct LowMem {
    /// Guest-writable DOS/BIOS/BASIC conventional low-memory scratch area
    /// (`0x0500..0x0CFF`, 2 KiB). Must NEVER hold host-private tables
    /// (`PM_VECTORS` lives in `DOS.DLL` `.bss`), because real-mode DOS
    /// drivers/games (e.g. OMF 2097 writing `0x05B1`) freely write `0050:xxxx`.
    dos_bios_scratch: [u8; 0x800],
    /// `1` when the active DPMI client is 32-bit (`client_use32`), `0` for 16-bit.
    /// Placed at `0x0D00` so Ring-3 `dpmi_host` can choose PM16 vs PM32 frames.
    dpmi_client_use32: u8,
    /// `1` when kernel `forced_tf` (`TF_DELAY`/`TF_LEARNING`) is projected
    /// without guest `user_tf`, so Ring-3 `dpmi_vec_common` strips `TF` from
    /// the hardware-pushed `EFLAGS` IRET frame at `0x0D01`.
    dpmi_forced_tf: u8,
    /// Current LIFO top of `rm_stack` (`0x0D02`) used by Ring-3 `dpmi_host`
    /// `0300h`/`0301h`/`0302h` calls across `toggle_vm86`.
    dpmi_rm_sp: u16,
    /// Scratch stack top (`0x0D04`, = `0x0D30`) for raw mode switches (`0306h`).
    dpmi_toggle_sp: u16,
    /// Far-jump scratch (`0x0D06..0x0D0B`: `off32` + `sel16`) for `0306h`.
    dpmi_jmp_off: u32,
    dpmi_jmp_sel: u16,
    /// Active `RmCallFrame` offset (`0x0D0C`) for `0300h`/`0301h`/`0302h` return.
    dpmi_active_frame: u16,
    _dpmi_pad1: u16,
    /// 32-byte scratch stack (`0x0D10..0x0D2F`, top `0x0D30`) for `0306h`.
    dpmi_toggle_stack: [u8; 32],
    /// 80-byte shared `INT 33h` mouse state (`0x0D30..0x0D7F`, matching
    /// `dos_abi::SharedMouseState`), directly readable from 16-bit `BIOS.ROM`
    /// (`0000:0D30`) and 32-bit `DOS.DLL`.
    mouse_state: [u8; dos_abi::SharedMouseState::SIZE],
    /// DOS internal tables (`0x0D80..0x1760`: boot PSP, first_mcb_seg, LOL,
    /// SFT, CDS, CD-ROM header, allocation media), initialized in Ring 3 by
    /// `DOS.DLL` (`loader::init_dos_lowmem`).
    dos_data: [u8; dos_abi::LOWMEM_DOS_DATA_SIZE],
    /// Diskette drive parameter table. IVT vector 1Eh points here (a real
    /// BIOS convention DOS-era code follows to tune step/settle times), and
    /// INT 13h AH=08h returns it in ES:DI.
    pub(super) ddpt: [u8; 11],
    /// DPMI 0.9 §3.1.2 locked PM stack (referred to as "host_stack" in
    /// the implementation). 4 KB host-provided buffer used for HW IRQ /
    /// exception / RM-callback handling in PM. Switched onto on the
    /// first reflection to PM and switched away from on outermost
    /// return. Two aliasing LDT selectors (PM16 with B=0, PM32 with
    /// B=1) point at this same buffer so SP values are portable across
    /// client bitness.
    host_stack: [u8; HOST_STACK_SIZE],

    /// Dedicated RM stack — host-provided buffer used by all kernel-
    /// orchestrated RM execution (BIOS reflection from PM, DPMI
    /// 0300/0301/0302 PM->RM calls, RM-side of callbacks). Reused per-thread
    /// across excursions and shared LIFO via `other_stack` (no snapshot copy).
    ///
    /// MUST be large enough for a real-mode interrupt handler's full stack
    /// frame. DPMI 0.9 §3.1.3's 200H is only the *client*-supplied minimum;
    /// the *host*-provided stack for ss=0 sim-INT / BIOS calls must hold the
    /// handler itself. At 200H it overflowed: the Bochs VGA BIOS's VESA
    /// `INT 10h/4F00` handler ran a few bytes past the buffer, and because
    /// `host_stack` (holding the live HostContinuation) sits immediately below
    /// this buffer, the overflow clobbered the HC's segment slots → a garbage
    /// paragraph got popped as a selector on the PM exit → kernel #GP, hanging
    /// every DPMI app under Bochs (whose VGA BIOS is stack-hungrier than
    /// QEMU's SeaBIOS). 4 KB matches what real DPMI extenders provide and
    /// leaves ample headroom, incl. LIFO-nested excursions. Paragraph-aligned
    /// because `host_stack` precedes it and is a multiple of 16 in size.
    rm_stack: [u8; RM_STACK_SIZE],
    /// Dedicated RM stack for Ring-3 `dpmi_host` (`0300h`/`0301h`/`0302h` via
    /// `toggle_vm86`), disjoint from `rm_stack` so kernel HW-IRQ reflection
    /// cannot overwrite active Ring-3 `RmCallFrame`s.
    dpmi_rm_stack: [u8; RM_STACK_SIZE],

    /// The video BIOS "static functionality table" (16 bytes) that INT 10h
    /// AH=1Bh points its caller at. On a real machine this lives in the video
    /// ROM; the substitute BIOS has no ROM, so it lives here — it must be at a
    /// *fixed guest-readable address*, because AH=1Bh hands out a far pointer
    /// the guest dereferences long after the call.
    video_static_info: [u8; 16],

    /// Stable VBE `VideoModePtr` target. A caller commonly reuses its 4F00h
    /// controller-info buffer for each 4F01h mode-info query while it walks
    /// this list, so the list cannot live inside the caller's output buffer.
    vbe_mode_list: [u16; VBE_MODE_LIST_CAPACITY],

    /// Copyable 32-bit VBE entry points published by INT 10h AX=4F0Ah.
    vbe_pm_interface: [u8; super::super::bios::vbe::VBE_PM_INTERFACE.len()],
}
const _: () = assert!(core::mem::offset_of!(LowMem, dos_bios_scratch) == 0);
const _: () = assert!(core::mem::offset_of!(LowMem, dpmi_client_use32) == 0x800);
const _: () = assert!(core::mem::offset_of!(LowMem, dpmi_rm_sp) == 0x802);
const _: () = assert!(core::mem::offset_of!(LowMem, dpmi_toggle_sp) == 0x804);
const _: () = assert!(core::mem::offset_of!(LowMem, dpmi_jmp_off) == 0x806);
const _: () = assert!(core::mem::offset_of!(LowMem, dpmi_jmp_sel) == 0x80A);
const _: () = assert!(core::mem::offset_of!(LowMem, dpmi_active_frame) == 0x80C);
const _: () = assert!(core::mem::offset_of!(LowMem, dpmi_toggle_stack) == 0x810);
const _: () = assert!(core::mem::offset_of!(LowMem, mouse_state) == 0x830);
const _: () = assert!(core::mem::offset_of!(LowMem, dos_data) == 0x880);
const _: () = assert!(LOW_MEM_BASE as usize + core::mem::size_of::<LowMem>() <= 0x1_0000);

/// Offset in `DPMI_CODE_SEL` (`USER_INT_SEL`) for Ring-3 chainable default BIOS/DOS
/// handlers (`dpmi_chain_table` at `0x0808..0x0837`).
pub(crate) const fn dpmi_chain_off(vector: u8) -> Option<u32> {
    match vector {
        0x16 => Some(0x0808),
        0x1A => Some(0x0810),
        0x1C => Some(0x0818),
        0x28 => Some(0x0820),
        0x4B => Some(0x0828),
        0x21 => Some(0x0830),
        _ => None,
    }
}

/// Default `(sel, off)` for PM interrupt `vector`.
pub(crate) const fn default_pm_vector(vector: u8) -> (u16, u32) {
    if vector != 0x21 {
        if let Some(off) = dpmi_chain_off(vector) {
            return (crate::kernel::dos::mode_transitions::DPMI_CODE_SEL, off);
        }
    }
    (crate::kernel::dos::mode_transitions::ROM_SEL, vector_slot_off(vector) as u32)
}

/// True if `(sel, off)` is the host's default (unhooked) PM handler for `vector`.
pub(crate) const fn is_default_pm_vector(vector: u8, sel: u16, off: u32) -> bool {
    if sel == crate::kernel::dos::mode_transitions::ROM_SEL
        && off == vector_slot_off(vector) as u32
    {
        return true;
    }
    if let Some(chain_off) = dpmi_chain_off(vector) {
        if sel == crate::kernel::dos::mode_transitions::DPMI_CODE_SEL && off == chain_off {
            return true;
        }
    }
    false
}

/// Read `(sel, off)` for PM interrupt `vector` from `DOS.DLL`'s `.bss` `PM_VECTORS`.
pub(crate) fn read_pm_vector<A: crate::Core>(machine: &A, vector: u8) -> (u16, u32) {
    let addr = dos_dll_header().pm_vectors as u64 + (vector as u64) * 8;
    let off = machine.read::<u32>(addr);
    let sel = machine.read::<u16>(addr + 4);
    (sel, off)
}

/// Snapshot all 256 PM interrupt vectors from `DOS.DLL`'s `.bss` `PM_VECTORS` (on EXEC).
pub(crate) fn read_all_pm_vectors<A: crate::Core>(machine: &A) -> [(u16, u32); 256] {
    let mut out = [(0u16, 0u32); 256];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = read_pm_vector(machine, i as u8);
    }
    out
}

/// Restore all 256 PM interrupt vectors into `DOS.DLL`'s `.bss` `PM_VECTORS` (on EXEC return).
pub(crate) fn write_all_pm_vectors<A: crate::Core>(
    machine: &mut A,
    vecs: &[(u16, u32); 256],
) {
    let mut entries = [PmVectorEntry::default(); 256];
    for (i, &(sel, off)) in vecs.iter().enumerate() {
        entries[i] = PmVectorEntry { off, sel, _pad: 0 };
    }
    machine.copy_to(dos_dll_header().pm_vectors as u64, bytemuck::bytes_of(&entries));
}

/// Fill `DOS.DLL`'s `.bss` `PM_VECTORS` with default entries and clear `dpmi_client_use32`.
pub(crate) fn reset_pm_vectors_mem<A: crate::Core>(machine: &mut A) {
    let mut entries = [PmVectorEntry::default(); 256];
    for (i, entry) in entries.iter_mut().enumerate() {
        let (sel, off) = default_pm_vector(i as u8);
        *entry = PmVectorEntry { off, sel, _pad: 0 };
    }
    machine.copy_to(dos_dll_header().pm_vectors as u64, bytemuck::bytes_of(&entries));
    set_dpmi_client_use32(machine, false);
    let rm_top = (LOW_MEM_BASE + core::mem::offset_of!(LowMem, dpmi_rm_stack) as u32 + RM_STACK_SIZE as u32) as u16;
    machine.write::<u16>((LOW_MEM_BASE + core::mem::offset_of!(LowMem, dpmi_rm_sp) as u32) as u64, rm_top);
    let toggle_top = (LOW_MEM_BASE + core::mem::offset_of!(LowMem, dpmi_toggle_stack) as u32 + 32) as u16;
    machine.write::<u16>((LOW_MEM_BASE + core::mem::offset_of!(LowMem, dpmi_toggle_sp) as u32) as u64, toggle_top);
    machine.write::<u16>((LOW_MEM_BASE + core::mem::offset_of!(LowMem, dpmi_active_frame) as u32) as u64, 0);
}

/// Publish the active DPMI client's bitness (`client_use32`) to `LowMem`.
pub(crate) fn set_dpmi_client_use32<A: crate::Core>(machine: &mut A, use32: bool) {
    let addr = LOW_MEM_BASE as u64 + core::mem::offset_of!(LowMem, dpmi_client_use32) as u64;
    machine.write::<u8>(addr, u8::from(use32));
}

/// Locked PM stack size (see `LowMem::host_stack`).
const HOST_STACK_SIZE: usize = 4096;

/// The locked PM stack is split in two:
///
///   [EXC_STACK_TOP .. HOST_STACK_SIZE]  rm-call / IRQ continuation chain,
///                                       growing down from `host_stack_empty_sp()`
///   [0 .. EXC_STACK_TOP]                exception-dispatch region
///
/// Exception dispatch must NEVER park its frames on the client's own stack:
/// per DPMI 0.9 the handler runs on a host-provided locked stack, and a
/// fixup-style handler (DOS/4GW) legitimately builds its resume IRET frame
/// at `fault_esp - 12` — i.e. right inside anything the host put directly
/// below the faulting ESP. So each dispatch gets a fixed slot here indexed
/// by the current exception nesting depth.
pub(in crate::kernel::dos) const EXC_STACK_TOP: u32 = 2048;
/// Per-nesting-level slot span in the exception region: 126 bytes of
/// host frames (HostContinuation + RetF + 0.9 + 1.0 frames) plus handler
/// scratch. Depth is capped at EXC_STACK_TOP / EXC_STACK_SLOT levels.
pub(in crate::kernel::dos) const EXC_STACK_SLOT: u32 = 1024;
/// Dedicated RM stack size (see `LowMem::rm_stack`).
const RM_STACK_SIZE: usize = 0x1000;
pub(in crate::kernel::dos) const VBE_MODE_LIST_CAPACITY: usize = 512;

/// Update the chain-head pointer that lives at `[LOL - 2]`.
pub(in crate::kernel::dos) fn set_first_mcb_seg<A: crate::Core>(machine: &mut A, seg: u16) {
    machine.write::<u16>(dos_abi::LOWMEM_FIRST_MCB_ADDR as u64, seg);
}

/// Linear addresses of the VGA ROM fonts in the `0xF000` BIOS ROM
/// (`0xFC000..0xFE5FF`, 3 pages). Moved out of `LowMem` to free ~9.5 KiB of
/// conventional memory below 640 KiB.
pub(crate) const ROM_FONT_8X8_OFF: u16 = 0xC000;
pub(crate) const ROM_FONT_8X14_OFF: u16 = 0xC800;
pub(crate) const ROM_FONT_8X16_OFF: u16 = 0xD600;

pub(in crate::kernel::dos) const fn font_8x8_addr() -> u32 {
    ROM_BASE + ROM_FONT_8X8_OFF as u32
}

pub(in crate::kernel::dos) const fn font_8x14_addr() -> u32 {
    ROM_BASE + ROM_FONT_8X14_OFF as u32
}

pub(in crate::kernel::dos) const fn font_8x16_addr() -> u32 {
    ROM_BASE + ROM_FONT_8X16_OFF as u32
}

/// Linear address of the video static functionality table (see
/// `LowMem::video_static_info`); the substitute BIOS seeds it and INT 10h
/// AH=1Bh publishes it as a far pointer.
pub(in crate::kernel::dos) fn video_static_info_addr() -> u32 {
    LOW_MEM_BASE + core::mem::offset_of!(LowMem, video_static_info) as u32
}

/// Linear address published as VBE ControllerInfo.VideoModePtr. LowMem stays
/// below 64 KiB, so segment zero plus this offset is a valid real-mode far
/// pointer.
pub(in crate::kernel::dos) fn vbe_mode_list_addr() -> u32 {
    let address = LOW_MEM_BASE + core::mem::offset_of!(LowMem, vbe_mode_list) as u32;
    debug_assert!(address + (VBE_MODE_LIST_CAPACITY * 2) as u32 <= 0x1_0000);
    address
}

pub(in crate::kernel::dos) fn vbe_pm_interface_addr() -> u32 {
    let address = LOW_MEM_BASE + core::mem::offset_of!(LowMem, vbe_pm_interface) as u32;
    debug_assert!(address + super::super::bios::vbe::VBE_PM_INTERFACE.len() as u32 <= 0x1_0000);
    address
}

/// Real-mode segment and linear base of the synthetic BIOS ROM (`0xF0000..0xFFFFF`).
pub(crate) const ROM_SEG: u16 = 0xF000;
pub(crate) const ROM_BASE: u32 = (ROM_SEG as u32) << 4;
/// Shared 1-byte `0xCC` (INT3) trap table in ROM (`0xFFE70..0xFFFAF`):
/// 256 default interrupt vector slots followed by 64 control/PMDOS/callback slots.
pub(crate) const ROM_VEC_OFF: u16 = 0xFE70;
pub(crate) const ROM_VEC_COUNT: u16 = 256;
pub(crate) const ROM_CTRL_OFF: u16 = 0xFF70;
pub(crate) const ROM_CTRL_COUNT: u16 = 64;
/// Real `IRET` (`0xCF`) dummy handler in ROM (`0xFFFB0`).
pub(crate) const ROM_IRET_OFF: u16 = 0xFFB0;
/// ROM offset of default interrupt vector `vector` (`0xFE70 + vector`).
pub(crate) const fn vector_slot_off(vector: u8) -> u16 {
    ROM_VEC_OFF + vector as u16
}

/// Typed ROM control and continuation `0xCC` trap slots (`0xFFF70..0xFFFAF`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ControlSlot {
    ResumeContinuation,
    MouseCbRet,
    VbeWindow,
    CountryUpcase,
    VbePm,
    PmdosInt10,
}

impl ControlSlot {
    pub(crate) const fn id(self) -> u8 {
        match self {
            Self::ResumeContinuation => 0x02,
            Self::MouseCbRet => 0x13,
            Self::VbeWindow => 0x14,
            Self::CountryUpcase => 0x16,
            Self::VbePm => 0x19,
            Self::PmdosInt10 => 0x1A,
        }
    }

    pub(crate) const fn from_id(id: u8) -> Option<Self> {
        match id {
            0x02 => Some(Self::ResumeContinuation),
            0x13 => Some(Self::MouseCbRet),
            0x14 => Some(Self::VbeWindow),
            0x16 => Some(Self::CountryUpcase),
            0x19 => Some(Self::VbePm),
            0x1A => Some(Self::PmdosInt10),
            _ => None,
        }
    }

    /// ROM offset of this slot (`0xFF70 + id`).
    pub(crate) const fn offset(self) -> u16 {
        ROM_CTRL_OFF + self.id() as u16
    }

    /// Packed real-mode far pointer `(ROM_SEG << 16) | offset`.
    pub(crate) const fn rm_far_ptr(self) -> u32 {
        ((ROM_SEG as u32) << 16) | (self.offset() as u32)
    }
}

/// First free paragraph past the kernel-owned low-mem area. The initial
/// DOS program's env arena lives here; its PSP at +0x10.
pub(in crate::kernel::dos) fn heap_start() -> u16 {
    let end = LOW_MEM_BASE as usize + core::mem::size_of::<LowMem>();
    ((end + 15) >> 4) as u16
}

/// Base linear address + size of the kernel-shared host stack, consumed
/// by dpmi when building the three aliasing LDT selectors (PM16, PM32,
/// VM86 paragraph) that all point at this same buffer.
pub(in crate::kernel::dos) fn host_stack_base() -> u32 {
    LOW_MEM_BASE + core::mem::offset_of!(LowMem, host_stack) as u32
}
pub(in crate::kernel::dos) fn host_stack_size() -> u32 {
    HOST_STACK_SIZE as u32
}
/// SP value within `HOST_STACK_PM*_SEL` for an empty locked stack. The
/// selectors have base = host_stack_base() and limit = size−1, so the
/// post-init SP that pushes decrement from is exactly `size`. Used by
/// the transition layer as the chain-empty PM default.
pub(in crate::kernel::dos) fn host_stack_empty_sp() -> u32 {
    host_stack_size()
}

/// Base linear address + size of the per-thread dedicated RM stack.
/// `rm_stack_seg()` returns the paragraph floor of the buffer's base;
/// callers must add `(base & 0xF)` to any in-segment offset they pass
/// to BIOS as SP, to compensate for any sub-paragraph alignment of
/// the buffer's start within the LowMem layout. `mode_transitions::rm_stack_top`
/// does this for the standard "fresh-excursion top of stack" SP.
pub(in crate::kernel::dos) fn rm_stack_base() -> u32 {
    LOW_MEM_BASE + core::mem::offset_of!(LowMem, rm_stack) as u32
}
pub(in crate::kernel::dos) fn rm_stack_size() -> u32 {
    RM_STACK_SIZE as u32
}
pub(in crate::kernel::dos) fn rm_stack_seg() -> u16 {
    (rm_stack_base() >> 4) as u16
}
/// Sub-paragraph offset of the buffer's base within `rm_stack_seg()`.
/// `rm_stack_seg() << 4 + rm_stack_align_offset()` == `rm_stack_base()`.
pub(in crate::kernel::dos) fn rm_stack_align_offset() -> u16 {
    (rm_stack_base() & 0xF) as u16
}

/// DOS country-info case map for the active guest code page.
pub(super) fn country_upcase(ch: u8) -> u8 {
    lib::codepage::current_codepage().uppercase(ch)
}

pub(crate) const fn vbe_window_ptr() -> u32 {
    ControlSlot::VbeWindow.rm_far_ptr()
}

/// Complete 64 KiB BIOS ROM image (`0xF0000..0xFFFFF`), page-aligned in kernel
/// `.rodata` so bare-metal maps these pages directly (shared RO+X, zero copy),
/// while hosted maps a single shared backing allocated once in direct RAM:
///   - `0x0000..`       : 16-bit C real-mode BIOS handlers + `BiosRomHeader`
///   - `0xC000..0xE5FF` : full VGA 8x8, 8x14, and 8x16 character tables
///   - `0xFA6E..0xFE6D` : IBM hardcoded low-128 8x8 font mirror
///   - `0xFE70..0xFFAF` : 320 x `0xCC` shared trap table (256 vec + 64 ctrl)
///   - `0xFFB0..0xFFB2` : `0xCF` (`rom_iret`), `F4 F4` (`rom_hlt_park`)
///   - `0xFFF5..0xFFFE` : `"01/01/95"` BIOS date, `0xFC` PC/AT model ID
#[repr(C, align(4096))]
struct BiosRomImage([u8; 0x1_0000]);

static BIOS_ROM_FALLBACK: BiosRomImage = BiosRomImage(*include_bytes!(env!("RETROOS_BIOS_RM")));

/// Load a DOS runtime image from `<c_root>/RETROOS/<name>` in VFS if present.
fn load_vfs_dos_image(rel_name: &str) -> Option<alloc::vec::Vec<u8>> {
    let root = crate::kernel::dos::c_root();
    let root_bytes = root.as_bytes();
    let mut path = alloc::vec::Vec::with_capacity(root_bytes.len() + 10 + rel_name.len());
    path.extend_from_slice(root_bytes);
    if !path.ends_with(b"/") {
        path.push(b'/');
    }
    path.extend_from_slice(b"RETROOS/");
    path.extend_from_slice(rel_name.as_bytes());
    crate::kernel::exec::load_file_resolved(&path).ok()
}

fn shared_bios_rom_ptr() -> core::ptr::NonNull<u8> {
    use core::sync::atomic::{AtomicPtr, Ordering};
    static BACKING: AtomicPtr<u8> = AtomicPtr::new(core::ptr::null_mut());
    let ptr = BACKING.load(Ordering::Acquire);
    if !ptr.is_null() {
        return core::ptr::NonNull::new(ptr).unwrap();
    }
    if let Some(bytes) = load_vfs_dos_image("BIOS.ROM")
        && bytes.len() == 0x1_0000
        && bytes[0xFFB0] == 0xCF
        && bytes[0xFFFE] == 0xFC
    {
        let alloc = crate::kernel::phys_mm::alloc_shared_pages(16);
        unsafe {
            core::ptr::copy_nonoverlapping(bytes.as_ptr(), alloc.as_ptr(), 0x1_0000);
        }
        return match BACKING.compare_exchange(core::ptr::null_mut(), alloc.as_ptr(), Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => alloc,
            Err(existing) => core::ptr::NonNull::new(existing).unwrap(),
        };
    }
    #[cfg(target_arch = "x86")]
    {
        let ptr = BIOS_ROM_FALLBACK.0.as_ptr() as *mut u8;
        let _ = BACKING.compare_exchange(core::ptr::null_mut(), ptr, Ordering::AcqRel, Ordering::Acquire);
        core::ptr::NonNull::new(BACKING.load(Ordering::Acquire)).unwrap()
    }
    #[cfg(not(target_arch = "x86"))]
    {
        let alloc = crate::kernel::phys_mm::alloc_shared_pages(16);
        unsafe {
            core::ptr::copy_nonoverlapping(BIOS_ROM_FALLBACK.0.as_ptr(), alloc.as_ptr(), 0x1_0000);
        }
        match BACKING.compare_exchange(core::ptr::null_mut(), alloc.as_ptr(), Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => alloc,
            Err(existing) => core::ptr::NonNull::new(existing).unwrap(),
        }
    }
}

struct DosDllRoSeg {
    vpage: usize,
    ptr: core::ptr::NonNull<u8>,
    pages: usize,
}
unsafe impl Send for DosDllRoSeg {}
unsafe impl Sync for DosDllRoSeg {}

struct DosDllRwSeg {
    vaddr: usize,
    memsz: usize,
    init: alloc::vec::Vec<u8>,
}

struct DosDllImage {
    header: dos_abi::DosDllHeader,
    ro: alloc::vec::Vec<DosDllRoSeg>,
    rw: alloc::vec::Vec<DosDllRwSeg>,
}

/// Shared 32-bit Ring-3 DOS personality ELF (`RETROOS/DOS.DLL`):
/// `R-X` `PT_LOAD` segments are backed by shared RO+X pages across processes;
/// `RW-` `PT_LOAD` segments (`.data`/`.bss`/guarded stacks) are mapped private RW per process.
fn shared_dos_dll() -> &'static DosDllImage {
    static IMAGE: spin::Once<DosDllImage> = spin::Once::new();
    IMAGE.call_once(|| {
        let bytes = load_vfs_dos_image("DOS.DLL")
            .filter(|b| !b.is_empty() && b.len() <= 0x0080_0000)
            .expect("RETROOS/DOS.DLL missing or invalid");
        let elf = lib::elf::Elf::parse(&bytes).expect("RETROOS/DOS.DLL invalid ELF");
        let mut ro = alloc::vec::Vec::new();
        let mut rw = alloc::vec::Vec::new();
        let mut header: Option<dos_abi::DosDllHeader> = None;
        for seg in elf.segments() {
            if seg.memsz == 0 {
                continue;
            }
            if !seg.is_writable() {
                assert_eq!(seg.vaddr & 0xFFF, 0, "DOS.DLL RO segment must be page-aligned");
                let pages = seg.memsz.div_ceil(4096);
                let alloc = crate::kernel::phys_mm::alloc_shared_pages(pages);
                unsafe {
                    core::ptr::write_bytes(alloc.as_ptr(), 0, pages * 4096);
                    if let Some(data) = seg.data {
                        let n = data.len().min(seg.memsz);
                        core::ptr::copy_nonoverlapping(data.as_ptr(), alloc.as_ptr(), n);
                    }
                }
                let hdr_va = (dos_abi::DOS_DLL_BASE + dos_abi::DLL_HEADER_OFF) as usize;
                let hdr_sz = core::mem::size_of::<dos_abi::DosDllHeader>();
                if hdr_va >= seg.vaddr && hdr_va + hdr_sz <= seg.vaddr + pages * 4096 {
                    let h = unsafe {
                        core::ptr::read_unaligned(
                            alloc.as_ptr().add(hdr_va - seg.vaddr).cast::<dos_abi::DosDllHeader>(),
                        )
                    };
                    if h.magic == dos_abi::DLL_HEADER_MAGIC {
                        header = Some(h);
                    }
                }
                ro.push(DosDllRoSeg { vpage: seg.vaddr >> 12, ptr: alloc, pages });
            } else {
                let init = seg.data.map(|d| d[..d.len().min(seg.memsz)].to_vec()).unwrap_or_default();
                rw.push(DosDllRwSeg { vaddr: seg.vaddr, memsz: seg.memsz, init });
            }
        }
        let header = header.expect("RETROOS/DOS.DLL missing valid DosDllHeader");
        assert!(!ro.is_empty() && !rw.is_empty(), "RETROOS/DOS.DLL missing RX/RW PT_LOAD segments");
        DosDllImage { header, ro, rw }
    })
}

#[inline]
pub(crate) fn dos_dll_header() -> &'static dos_abi::DosDllHeader {
    &shared_dos_dll().header
}

#[inline]
pub(crate) fn dos_dll_data_addr(offset: usize) -> u64 {
    dos_dll_header().data as u64 + offset as u64
}

pub(in crate::kernel::dos) fn setup_ivt<A: crate::Core>(machine: &mut A, _regs: &mut Regs) {
    // Load shared 64 KiB BIOS.ROM and 32-bit DOS.DLL ELF from RETROOS/ in VFS.
    let rom_ptr = shared_bios_rom_ptr();
    let dll = shared_dos_dll();
    for seg in &dll.ro {
        unsafe {
            crate::kernel::platform::map_shared_ro_pages(machine, seg.vpage, seg.ptr, seg.pages);
        }
    }
    for seg in &dll.rw {
        let start_page = seg.vaddr >> 12;
        let end_page = (seg.vaddr + seg.memsz).div_ceil(4096);
        crate::kernel::memory::fresh(machine, start_page, end_page - start_page);
        if !seg.init.is_empty() {
            machine.copy_to(seg.vaddr as u64, &seg.init);
        }
    }
    let hdr = &dll.header;
    let d = |off: usize| hdr.data as u64 + off as u64;
    machine.write::<u32>(d(core::mem::offset_of!(dos_abi::DosDllData, sp)), hdr.main_stack_top);
    machine.write::<u32>(d(core::mem::offset_of!(dos_abi::DosDllData, cdrom_header)), dos_abi::LOWMEM_CDROM_HDR_ADDR);
    machine.write::<u32>(d(core::mem::offset_of!(dos_abi::DosDllData, indos_flag)), dos_abi::LOWMEM_INDOS_FLAG_ADDR);
    machine.write::<u32>(d(core::mem::offset_of!(dos_abi::DosDllData, lol)), dos_abi::LOWMEM_LOL_ADDR);
    machine.write::<u32>(d(core::mem::offset_of!(dos_abi::DosDllData, alloc_media)), dos_abi::LOWMEM_ALLOC_MEDIA_ADDR);
    machine.write::<u64>(d(core::mem::offset_of!(dos_abi::DosDllData, fallback_now)), machine.now());
    machine.write::<u8>(
        d(core::mem::offset_of!(dos_abi::DosDllData, sb_hw_present)),
        crate::kernel::platform::sound_blaster_present() as u8,
    );

    reset_pm_vectors_mem(machine);
    crate::kernel::dos::mode_transitions::write_locked_stack(
        machine,
        &dos_abi::SharedLockedStack::new_with_stacks(
            host_stack_empty_sp(),
            rm_stack_seg(),
            rm_stack_align_offset() + (rm_stack_size() as u16) - 2,
        ),
    );
    let rom_start_page = (ROM_BASE as usize) / 4096;
    unsafe {
        crate::kernel::platform::map_shared_ro_pages(machine, rom_start_page, rom_ptr, 16);
    }

    // DOS always sees the Rust substitute BIOS. Native firmware is a private
    // implementation detail of BiosDisplayWorkspace and is never entered in
    // a personality's address space.
    crate::kernel::dos::bios::install(machine);

    // Wire pure guest-local VM86 ROM handlers and VM86 -> 32-bit DOS.DLL bridges
    // (still in segment ROM_SEG so `ivt_seg != ROM_SEG` hook detection remains exact).
    for &(int_num, off) in &[
        (0x08u8, dos_abi::ROM_VM86_INT08_OFF),
        (0x09u8, dos_abi::ROM_BIOS_INT09_OFF),
        (0x0Au8, dos_abi::ROM_VM86_EOI_MASTER_OFF),
        (0x0Bu8, dos_abi::ROM_VM86_EOI_MASTER_OFF),
        (0x0Cu8, dos_abi::ROM_VM86_EOI_MASTER_OFF),
        (0x0Du8, dos_abi::ROM_VM86_EOI_MASTER_OFF),
        (0x0Eu8, dos_abi::ROM_VM86_EOI_MASTER_OFF),
        (0x0Fu8, dos_abi::ROM_VM86_EOI_MASTER_OFF),
        (0x10u8, dos_abi::ROM_VM86_INT10_OFF),
        (0x11u8, dos_abi::ROM_BIOS_INT11_OFF),
        (0x12u8, dos_abi::ROM_BIOS_INT12_OFF),
        (0x16u8, dos_abi::ROM_BIOS_INT16_OFF),
        (0x1Au8, dos_abi::ROM_BIOS_INT1A_OFF),
        (0x1Cu8, ROM_IRET_OFF),
        (0x21u8, dos_abi::ROM_VM86_INT21_OFF),
        (0x25u8, dos_abi::ROM_VM86_INT25_26_OFF),
        (0x26u8, dos_abi::ROM_VM86_INT25_26_OFF),
        (0x28u8, ROM_IRET_OFF),
        (0x29u8, dos_abi::ROM_VM86_INT29_OFF),
        (0x2Fu8, dos_abi::ROM_VM86_INT2F_OFF),
        (0x33u8, dos_abi::ROM_BIOS_INT33_OFF),
        (0x4Bu8, ROM_IRET_OFF),
        (0x67u8, dos_abi::ROM_VM86_INT67_OFF),
        (0x70u8, dos_abi::ROM_VM86_EOI_SLAVE_OFF),
        (0x71u8, dos_abi::ROM_VM86_EOI_SLAVE_OFF),
        (0x72u8, dos_abi::ROM_VM86_EOI_SLAVE_OFF),
        (0x73u8, dos_abi::ROM_VM86_EOI_SLAVE_OFF),
        (0x74u8, dos_abi::ROM_VM86_EOI_SLAVE_OFF),
        (0x75u8, dos_abi::ROM_VM86_EOI_SLAVE_OFF),
        (0x76u8, dos_abi::ROM_VM86_EOI_SLAVE_OFF),
        (0x77u8, dos_abi::ROM_VM86_EOI_SLAVE_OFF),
        (0x7Au8, dos_abi::ROM_VM86_INT7A_OFF),
    ] {
        write_u16(machine, 0, (int_num as u32) * 4, off);
        write_u16(machine, 0, (int_num as u32) * 4 + 2, ROM_SEG);
    }

    // Hook the DOS/BIOS soft INTs we still intercept directly in the kernel
    // ROM trap table (`0xF000:FE70 + int_num`).
    for &int_num in &[0x13u8, 0x20, 0x2E] {
        write_u16(machine, 0, (int_num as u32) * 4, vector_slot_off(int_num));
        write_u16(machine, 0, (int_num as u32) * 4 + 2, ROM_SEG);
    }

    // Diskette parameter table (1.44M defaults: 512-byte sectors, 18 spt),
    // pointed at by IVT 1Eh per BIOS convention and returned by INT 13h AH=08h.
    let ddpt_addr = LOW_MEM_BASE + core::mem::offset_of!(LowMem, ddpt) as u32;
    machine.write::<[u8; 11]>(
        ddpt_addr as u64,
        [0xAF, 0x02, 0x25, 0x02, 18, 0x1B, 0xFF, 0x6C, 0xF6, 0x0F, 0x08],
    );
    write_u16(machine, 0, 0x1E * 4, (ddpt_addr & 0xF) as u16);
    write_u16(machine, 0, 0x1E * 4 + 2, (ddpt_addr >> 4) as u16);

    // Force NumLock OFF in the BIOS keyboard-flags byte (40:17 bit 5).
    let kbd_flags = crate::kernel::dos::Bda::keyboard_flags(machine) & !0x20;
    crate::kernel::dos::Bda::set_keyboard_flags(machine, kbd_flags);
}

/// Publish the active locale/codepage IDs and case-map far pointer into
/// `DosDllData` so `DOS.DLL` serves `AH=38h` and `AX=6601h` in Ring 3.
pub(crate) fn publish_locale_to_dll<A: crate::Core>(machine: &mut A) {
    machine.write::<u16>(dos_dll_data_addr(core::mem::offset_of!(dos_abi::DosDllData, country_id)), lib::locale::current().country);
    machine.write::<u16>(dos_dll_data_addr(core::mem::offset_of!(dos_abi::DosDllData, codepage)), lib::codepage::current_codepage().id);
    machine.write::<u16>(dos_dll_data_addr(core::mem::offset_of!(dos_abi::DosDllData, oem_codepage)), lib::locale::system_oem());
    machine.write::<u32>(
        dos_dll_data_addr(core::mem::offset_of!(dos_abi::DosDllData, country_upcase_ptr)),
        ControlSlot::CountryUpcase.rm_far_ptr(),
    );
}

/// Publish the DFS drive mount table, `current_drive`, and per-drive CWDs into
/// `DosDllData` so `DOS.DLL` owns path resolution in Ring 3.
pub(crate) fn publish_dfs_to_dll<A: crate::Core>(
    machine: &mut A,
    dfs_state: &dfs::DfsState,
) {
    publish_locale_to_dll(machine);
    machine.write::<u8>(dos_dll_data_addr(core::mem::offset_of!(dos_abi::DosDllData, current_drive)), b'A' + dfs_state.current_drive_number());
    machine.write::<u8>(dos_dll_data_addr(core::mem::offset_of!(dos_abi::DosDllData, last_drive)), dfs::last_drive());
    let prefixes_base = dos_dll_data_addr(core::mem::offset_of!(dos_abi::DosDllData, drive_prefixes));
    let cwds_base = dos_dll_data_addr(core::mem::offset_of!(dos_abi::DosDllData, drive_cwds));
    let c_root = dfs::c_root();
    for i in 0..dos_abi::DLL_DRIVE_COUNT {
        let letter = b'A' + i as u8;
        let slot_addr = prefixes_base + (i as u64) * (dos_abi::DLL_DRIVE_PREFIX_STRIDE as u64);
        let mut entry = [0u8; 128];
        let (valid, prefix, flags): (bool, &[u8], u8) = match letter {
            b'A' => (true, b"floppya", dos_abi::DLL_DRIVE_FLAG_VALID | dos_abi::DLL_DRIVE_FLAG_REMOVABLE),
            b'B' => (true, b"floppyb", dos_abi::DLL_DRIVE_FLAG_VALID | dos_abi::DLL_DRIVE_FLAG_REMOVABLE),
            b'C' => {
                let p = c_root.as_bytes();
                let p = if p.last() == Some(&b'/') { &p[..p.len() - 1] } else { p };
                (true, p, dos_abi::DLL_DRIVE_FLAG_VALID)
            }
            b'D' => (
                true,
                b"cdrom",
                dos_abi::DLL_DRIVE_FLAG_VALID
                    | dos_abi::DLL_DRIVE_FLAG_REMOVABLE
                    | dos_abi::DLL_DRIVE_FLAG_REMOTE
                    | dos_abi::DLL_DRIVE_FLAG_IMMUTABLE,
            ),
            _ => match dfs::extra_drive_prefix(letter) {
                Some(p) => {
                    let p = if p.last() == Some(&b'/') { &p[..p.len() - 1] } else { p };
                    let remote = if letter == b'H' { dos_abi::DLL_DRIVE_FLAG_REMOTE } else { 0 };
                    (true, p, dos_abi::DLL_DRIVE_FLAG_VALID | remote)
                }
                None => (false, &[], 0),
            },
        };
        if valid {
            let n = prefix.len().min(126);
            entry[0] = n as u8;
            entry[1] = flags;
            entry[2..2 + n].copy_from_slice(&prefix[..n]);
        }
        machine.copy_to(slot_addr, &entry);

        let cwd_addr = cwds_base + (i as u64) * (dos_abi::DLL_DRIVE_CWD_STRIDE as u64);
        let mut cwd_buf = [0u8; 64];
        if let Some(cwd) = dfs_state.get_cwd_for(letter) {
            let n = cwd.len().min(63);
            cwd_buf[..n].copy_from_slice(&cwd[..n]);
        }
        machine.copy_to(cwd_addr, &cwd_buf);
    }
}

/// Sync `current_drive` and per-drive CWDs from `DosDllData` back into
/// `dos.dfs` before kernel fallback handlers (e.g. `AH=4Bh` EXEC).
pub(crate) fn sync_dfs_from_dll<A: crate::Core>(
    machine: &A,
    dfs_state: &mut dfs::DfsState,
) {
    let drv = machine.read::<u8>(dos_dll_data_addr(core::mem::offset_of!(dos_abi::DosDllData, current_drive)));
    if (b'A'..=b'L').contains(&drv) {
        let _ = dfs_state.select_drive(drv);
    }
    let cwds_base = dos_dll_data_addr(core::mem::offset_of!(dos_abi::DosDllData, drive_cwds));
    for i in 0..dos_abi::DLL_DRIVE_COUNT {
        let letter = b'A' + i as u8;
        let cwd_addr = cwds_base + (i as u64) * (dos_abi::DLL_DRIVE_CWD_STRIDE as u64);
        let mut cwd_buf = [0u8; 64];
        machine.copy_from(cwd_addr, &mut cwd_buf);
        let len = cwd_buf.iter().position(|&b| b == 0).unwrap_or(63);
        dfs_state.set_cwd_for_drive(letter, &cwd_buf[..len]);
    }
}
