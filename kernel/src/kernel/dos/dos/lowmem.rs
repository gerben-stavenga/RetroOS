//! DOS low-memory structures, PSP/JFT, interrupt stubs and system tables.

use crate::Regs;
use crate::kernel::thread;
use crate::kernel::dos::{dfs, xms};
use crate::kernel::dos::machine::write_u16;
use super::exec::ParentRef;

pub(super) fn psp_struct_seg<A: crate::Core>(dos: &thread::DosState<A>) -> u16 {
    dos.current_psp
}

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
const NUM_DRIVES: u8 = 12;
const SFT_ENTRIES: usize = 20;

/// Entries in the PSP's inline Job File Table. AH=67h can replace it with an
/// allocated external table and update PSP:34h to point there.
pub(crate) const PSP_JFT_LEN: usize = 20;

/// A handle with no slot in the process's active Job File Table.
///
/// A caller that has just opened, created or duplicated a file must treat this
/// as fatal for that handle: DOS has nowhere to record it, so as far as the
/// program is concerned the handle cannot exist, and the call has to come back
/// as error 4 ("too many open files"). Real DOS answers that once the table is
/// full, and a client that gets it closes something and retries.
///
/// Handing the handle out anyway and merely declining to record it is what
/// broke Dark Forces after Duke3D: DOS/4GW holds ~16 concurrent opens of the
/// .EXE while scanning it, which just fits under 20 from a clean shell.
/// Launched from DN after a child has run, DN is still holding DN.OVR and
/// DN.DLG, the inherited JFT starts two slots higher, the scan ran off the end
/// of the table, and DOS/4GW — never told to back off — bailed to its error
/// handler instead.
#[derive(Debug, Clone, Copy)]
pub(crate) struct JftFull;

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

    /// Segment of an AH=67h-allocated JFT, if the inline table is not active.
    pub fn external_jft_seg<A: crate::Core>(machine: &mut A, psp_seg: u16) -> Option<u16> {
        let base = Self::base(psp_seg);
        let off = machine.read::<u16>((base + core::mem::offset_of!(Self, jft_far_off)) as u64);
        let seg = machine.read::<u16>((base + core::mem::offset_of!(Self, jft_far_seg)) as u64);
        if off == 0x0018 && seg == psp_seg { None } else { Some(seg) }
    }

    /// Select a new active JFT and publish its capacity in the PSP.
    pub fn set_jft_location<A: crate::Core>(machine: &mut A, psp_seg: u16, count: u16, off: u16, seg: u16) {
        let base = Self::base(psp_seg);
        machine.write::<u16>((base + core::mem::offset_of!(Self, max_files)) as u64, count);
        machine.write::<u16>((base + core::mem::offset_of!(Self, jft_far_off)) as u64, off);
        machine.write::<u16>((base + core::mem::offset_of!(Self, jft_far_seg)) as u64, seg);
    }

    /// Record one entry in the process's active Job File Table.
    ///
    /// `Err(JftFull)` when the handle has no slot in the table. This is the one
    /// place the active table's bound is checked, so callers that are recording
    /// a handle must deal with a handle DOS cannot represent.
    pub fn set_jft<A: crate::Core>(machine: &mut A, psp_seg: u16, idx: usize, val: u8)
        -> Result<(), JftFull>
    {
        if idx >= Self::max_files(machine, psp_seg) as usize { return Err(JftFull); }
        let addr = Self::jft_addr(machine, psp_seg) + idx;
        machine.write::<u8>(addr as u64, val);
        Ok(())
    }

    /// Release one Job File Table slot.
    ///
    /// Unlike recording a handle, this genuinely may address a slot the table
    /// does not have, and that is not an error: DOS lets a program close the
    /// std handles and our out-of-band `NULL_FILE_HANDLE` / `EMS_DEVICE_HANDLE`
    /// (98/99), which by construction live outside the JFT. There is nothing to
    /// clear, so the write is skipped and the close still succeeds.
    pub fn clear_jft<A: crate::Core>(machine: &mut A, psp_seg: u16, idx: usize) {
        let _ = Self::set_jft(machine, psp_seg, idx, 0xFF);
    }
    /// Install a command-tail at PSP[0x80] (length byte + bytes + CR).
    pub fn set_cmdline<A: crate::Core>(machine: &mut A, psp_seg: u16, tail: &[u8]) {
        // `0x0D` terminates a DOS PSP command tail; callers like DN's loader
        // sometimes include the trailing CR in the length byte, which otherwise
        // leaks `\r` into the child's argv.
        let n = tail.iter().position(|&b| b == 0x0D).unwrap_or(tail.len()).min(126);
        let base = Self::base(psp_seg);
        machine.write::<u8>((base + core::mem::offset_of!(Self, cmdline_len)) as u64, n as u8);
        let cmd = base + core::mem::offset_of!(Self, cmdline);
        machine.copy_to(cmd as u64, &tail[..n]);
        machine.write::<u8>((cmd + n) as u64, 0x0D);
    }
}
impl Default for Psp {
    fn default() -> Self { bytemuck::Zeroable::zeroed() }
}

/// One System File Table entry (DOS 3+ format, 59 bytes).
#[repr(C, packed)]
#[derive(Clone, Copy, bytemuck::Pod, bytemuck::Zeroable)]
struct SftEntry {
    refcount: u16,        // 0x00
    open_mode: u16,       // 0x02
    attribute: u8,        // 0x04
    device_info: u16,     // 0x05
    _reserved_07: [u8; 6],// 0x07
    time: u16,            // 0x0D
    date: u16,            // 0x0F
    size: u32,            // 0x11
    position: u32,        // 0x15
    _trailer: [u8; 34],   // 0x19-0x3A (filename + DOS-internal fields we don't fill)
}
const _: () = assert!(core::mem::size_of::<SftEntry>() == 59);
impl Default for SftEntry {
    fn default() -> Self { bytemuck::Zeroable::zeroed() }
}

/// SFT header followed by the entry array. Total 1186 bytes.
#[repr(C, packed)]
#[derive(Clone, Copy, Default, bytemuck::Pod, bytemuck::Zeroable)]
struct Sft {
    next: u32,                       // 0x00 — far ptr to next SFT block (FFFF:FFFF = end)
    count: u16,                      // 0x04
    entries: [SftEntry; SFT_ENTRIES],
}

/// List-of-Lists (DOS internal). Only the fields we actually fill are named;
/// the rest is reserved padding.
#[repr(C, packed)]
#[derive(Clone, Copy, bytemuck::Pod, bytemuck::Zeroable)]
pub(super) struct Lol {
    _reserved_00: [u8; 4],
    sft_off: u16,                    // 0x04 — far ptr to SFT (off, seg)
    sft_seg: u16,
    _reserved_08: [u8; 14],
    cds_off: u16,                    // 0x16 — far ptr to CDS array
    cds_seg: u16,
    _reserved_1a: [u8; 6],
    block_devs: u8,                  // 0x20
    last_drive: u8,                  // 0x21
    _trailer: [u8; 30],
}
const _: () = assert!(core::mem::size_of::<Lol>() == 0x40);
impl Default for Lol {
    fn default() -> Self { bytemuck::Zeroable::zeroed() }
}

/// Current Directory Structure (one per drive letter, DOS 3.3 format).
#[repr(C, packed)]
#[derive(Clone, Copy, bytemuck::Pod, bytemuck::Zeroable)]
struct CdsEntry {
    path: [u8; 67],                  // 0x00 — ASCIIZ (e.g. "C:\")
    flags: u16,                      // 0x43 — 0x4000 = valid physical drive
    _reserved_45: [u8; 10],
    backslash_off: u16,              // 0x4F — offset of '\' in `path`
}
const _: () = assert!(core::mem::size_of::<CdsEntry>() == 81);
impl Default for CdsEntry {
    fn default() -> Self { bytemuck::Zeroable::zeroed() }
}

/// DOS block-device header published through MSCDEX AX=1501h.
///
/// The strategy and interrupt offsets name a shared RETF stub in the same
/// segment. CD-specific requests will eventually use AX=1510h; keeping these
/// entry points valid prevents software which inspects the driver chain from
/// finding a dangling header meanwhile.
#[repr(C, packed)]
#[derive(Clone, Copy, bytemuck::Pod, bytemuck::Zeroable)]
pub(super) struct CdromDeviceHeader {
    next: u32,
    attributes: u16,
    strategy: u16,
    interrupt: u16,
    name: [u8; 8],
    reserved: u16,
    drive_letter: u8,
    subunits: u8,
}
const _: () = assert!(core::mem::size_of::<CdromDeviceHeader>() == 22);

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
    /// Guest-visible PM interrupt vector table (`0x0500..0x0CFF`, 2 KiB).
    /// Single source of truth shared between Ring-3 `dpmi_host` (`0204h`/`0205h`
    /// and direct PM hook dispatch) and kernel (`INT 21h AH=25h/35h`, IRQs).
    pm_vectors: [PmVectorEntry; 256],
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
    /// Bootstrap sentinel PSP. Acts as the parent_psp / chain terminator
    /// for the very first program loaded (and as a fixed segment we hand
    /// out as a parent reference for cross-AS fork+exec where the actual
    /// parent's PSP isn't reachable). Real DOS keeps an analogous internal
    /// PSP in its resident kernel data — it lives below `heap_start` and
    /// is *not* part of the MCB chain.
    pub(super) boot_psp:  Psp,                    // 0x700: 256 bytes
    /// First MCB seg in the DOS memory chain. Real DOS stores this at
    /// `[LOL - 2]` (one WORD before the List of Lists structure). Programs
    /// (DOS/4G stubs, MEM utilities, etc.) call AH=52h to get the LOL
    /// pointer and then read the WORD just below it to find the chain
    /// head. `sync_mcb_chain` writes the current `dos.heap_base_seg` here
    /// every time the chain is updated.
    first_mcb_seg: u16,
    pub(super) lol:       Lol,                    // 0x902
    sft:       Sft,
    cds:       [CdsEntry; NUM_DRIVES as usize],
    pub(super) cdrom_header: CdromDeviceHeader,
    pub(super) allocation_media: [u8; 26],
    cdrom_retf: u8,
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
const _: () = assert!(core::mem::offset_of!(LowMem, pm_vectors) == 0);
const _: () = assert!(core::mem::offset_of!(LowMem, dpmi_client_use32) == 0x800);
const _: () = assert!(core::mem::offset_of!(LowMem, dpmi_rm_sp) == 0x802);
const _: () = assert!(core::mem::offset_of!(LowMem, dpmi_toggle_sp) == 0x804);
const _: () = assert!(core::mem::offset_of!(LowMem, dpmi_jmp_off) == 0x806);
const _: () = assert!(core::mem::offset_of!(LowMem, dpmi_jmp_sel) == 0x80A);
const _: () = assert!(core::mem::offset_of!(LowMem, dpmi_active_frame) == 0x80C);
const _: () = assert!(core::mem::offset_of!(LowMem, dpmi_toggle_stack) == 0x810);
const _: () = assert!(core::mem::offset_of!(LowMem, boot_psp) % 16 == 0);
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

/// Read `(sel, off)` for PM interrupt `vector` from `LowMem::pm_vectors`.
pub(crate) fn read_pm_vector<A: crate::Core>(machine: &A, vector: u8) -> (u16, u32) {
    let addr = LOW_MEM_BASE as u64 + (vector as u64) * 8;
    let off = machine.read::<u32>(addr);
    let sel = machine.read::<u16>(addr + 4);
    (sel, off)
}

/// Write `(sel, off)` for PM interrupt `vector` into `LowMem::pm_vectors`.
pub(crate) fn write_pm_vector<A: crate::Core>(
    machine: &mut A,
    vector: u8,
    sel: u16,
    off: u32,
) {
    let addr = LOW_MEM_BASE as u64 + (vector as u64) * 8;
    machine.write::<PmVectorEntry>(addr, PmVectorEntry { off, sel, _pad: 0 });
}

/// Snapshot all 256 PM interrupt vectors from `LowMem::pm_vectors` (on EXEC).
pub(crate) fn read_all_pm_vectors<A: crate::Core>(machine: &A) -> [(u16, u32); 256] {
    let mut out = [(0u16, 0u32); 256];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = read_pm_vector(machine, i as u8);
    }
    out
}

/// Restore all 256 PM interrupt vectors into `LowMem::pm_vectors` (on EXEC return).
pub(crate) fn write_all_pm_vectors<A: crate::Core>(
    machine: &mut A,
    vecs: &[(u16, u32); 256],
) {
    let mut entries = [PmVectorEntry::default(); 256];
    for (i, &(sel, off)) in vecs.iter().enumerate() {
        entries[i] = PmVectorEntry { off, sel, _pad: 0 };
    }
    machine.copy_to(LOW_MEM_BASE as u64, bytemuck::bytes_of(&entries));
}

/// Fill `LowMem::pm_vectors` with default entries and clear `dpmi_client_use32`.
pub(crate) fn reset_pm_vectors_mem<A: crate::Core>(machine: &mut A) {
    let mut entries = [PmVectorEntry::default(); 256];
    for (i, entry) in entries.iter_mut().enumerate() {
        let (sel, off) = default_pm_vector(i as u8);
        *entry = PmVectorEntry { off, sel, _pad: 0 };
    }
    machine.copy_to(LOW_MEM_BASE as u64, bytemuck::bytes_of(&entries));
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

/// Linear address of a `LowMem` field, e.g. `lm_field(offset_of!(LowMem, lol))`.
/// The kernel-owned low-mem area is a *projection* written into guest memory
/// field-by-field through the vcpu — never borrowed as a Rust struct (it sits at
/// a fixed low address the guest can also reach).
#[inline]
fn lm_field(field_off: usize) -> usize { LOW_MEM_BASE as usize + field_off }

/// Update the chain-head pointer that lives at `[LOL - 2]`. Called from
/// `sync_mcb_chain` so AH=52h-style chain walkers see the current
/// `heap_base_seg`.
pub(in crate::kernel::dos) fn set_first_mcb_seg<A: crate::Core>(machine: &mut A, seg: u16) {
    machine.write::<u16>((lm_field(core::mem::offset_of!(LowMem, first_mcb_seg))) as u64, seg);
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
/// Suspended-call `HLT` park (`F4 F4`) in ROM (`0xFFFB1..0xFFFB2`).
pub(crate) const ROM_HLT_OFF: u16 = 0xFFB1;

/// ROM offset of default interrupt vector `vector` (`0xFE70 + vector`).
pub(crate) const fn vector_slot_off(vector: u8) -> u16 {
    ROM_VEC_OFF + vector as u16
}

/// Number of real-mode DPMI callback slots allocated in the ROM control table.
pub(crate) const CALLBACK_COUNT: usize = 15;
const CB_BASE_ID: u8 = 4;
const CB_END_ID: u8 = CB_BASE_ID + CALLBACK_COUNT as u8 - 1;

/// Typed ROM control, PMDOS, and callback `0xCC` trap slots (`0xFFF70..0xFFFAF`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ControlSlot {
    Xms,
    DpmiEntry,
    ResumeContinuation,
    Callback(u8),
    MouseCbRet,
    VbeWindow,
    KbdInterceptReturn,
    CountryUpcase,
    Ipx,
    IpxReturn,
    VbePm,
    PmdosInt10,
    PmdosInt33,
    ExceptionRetV10,
    PmdosInt21,
    ExceptionRet,
}

impl ControlSlot {
    pub(crate) const fn id(self) -> u8 {
        match self {
            Self::Xms => 0x00,
            Self::DpmiEntry => 0x01,
            Self::ResumeContinuation => 0x02,
            Self::Callback(i) => CB_BASE_ID + i,
            Self::MouseCbRet => 0x13,
            Self::VbeWindow => 0x14,
            Self::KbdInterceptReturn => 0x15,
            Self::CountryUpcase => 0x16,
            Self::Ipx => 0x17,
            Self::IpxReturn => 0x18,
            Self::VbePm => 0x19,
            Self::PmdosInt10 => 0x1A,
            Self::PmdosInt33 => 0x1B,
            Self::ExceptionRetV10 => 0x1C,
            Self::PmdosInt21 => 0x1D,
            Self::ExceptionRet => 0x1F,
        }
    }

    pub(crate) const fn from_id(id: u8) -> Option<Self> {
        match id {
            0x00 => Some(Self::Xms),
            0x01 => Some(Self::DpmiEntry),
            0x02 => Some(Self::ResumeContinuation),
            CB_BASE_ID..=CB_END_ID => Some(Self::Callback(id - CB_BASE_ID)),
            0x13 => Some(Self::MouseCbRet),
            0x14 => Some(Self::VbeWindow),
            0x15 => Some(Self::KbdInterceptReturn),
            0x16 => Some(Self::CountryUpcase),
            0x17 => Some(Self::Ipx),
            0x18 => Some(Self::IpxReturn),
            0x19 => Some(Self::VbePm),
            0x1A => Some(Self::PmdosInt10),
            0x1B => Some(Self::PmdosInt33),
            0x1C => Some(Self::ExceptionRetV10),
            0x1D => Some(Self::PmdosInt21),
            0x1F => Some(Self::ExceptionRet),
            _ => None,
        }
    }

    /// ROM offset of this slot (`0xFF70 + id`).
    pub(crate) const fn offset(self) -> u16 {
        ROM_CTRL_OFF + self.id() as u16
    }

    /// Decode a ROM control slot from its entry offset (`0xFF70..0xFFB0`).
    pub(crate) const fn from_offset(offset: u16) -> Option<Self> {
        if offset < ROM_CTRL_OFF { return None; }
        let delta = offset - ROM_CTRL_OFF;
        if delta >= ROM_CTRL_COUNT { return None; }
        Self::from_id(delta as u8)
    }

    /// Packed real-mode far pointer `(ROM_SEG << 16) | offset`.
    pub(crate) const fn rm_far_ptr(self) -> u32 {
        ((ROM_SEG as u32) << 16) | (self.offset() as u32)
    }
}
/// Offset within SYSPSP of the INDOS flag byte (permanently zero).
/// Placed in the "command tail" area since the system PSP never runs.
pub(super) const INDOS_FLAG_OFFSET: u16 = 0xFE;

/// First free paragraph past the kernel-owned low-mem area. The initial
/// DOS program's env arena lives here; its PSP at +0x10.
pub(in crate::kernel::dos) fn heap_start() -> u16 {
    let end = LOW_MEM_BASE as usize + core::mem::size_of::<LowMem>();
    ((end + 15) >> 4) as u16
}

pub(in crate::kernel::dos) fn boot_psp_seg() -> u16 {
    ((LOW_MEM_BASE + core::mem::offset_of!(LowMem, boot_psp) as u32) >> 4) as u16
}
/// Bootstrap parent reference for the initial program load. The env is the
/// kernel's compiled-in `MASTER_ENV` (no allocation needed); the parent
/// PSP is the boot sentinel.
pub(in crate::kernel::dos) fn boot_parent_with_env<'a>(env: &'a [u8]) -> ParentRef<'a> {
    ParentRef { psp_seg: boot_psp_seg(), env }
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

/// Default size of an env block in paragraphs. Env is allocated from the
/// MCB chain like any other AH=48 block — its size is decided at alloc
/// time, not baked into a static struct.
pub(in crate::kernel::dos) const ENV_PARAS: u16 = 32;       // = 512 bytes (DOS5 typical /E:512)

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

fn rom_header_u16(rom: core::ptr::NonNull<u8>, index: usize) -> u16 {
    let off = index * 2;
    unsafe {
        let p = rom.as_ptr().add(off);
        u16::from_le_bytes([*p, *p.add(1)])
    }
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
        && u16::from_le_bytes([bytes[0], bytes[1]]) == 0xB105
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

/// Shared 32-bit Ring-3 DOS personality DLL (`RETROOS/DOS.DLL`), mapped RO+X at `0xBF00_0000`.
const DOS_DLL_RAW: &[u8] = include_bytes!(env!("RETROOS_DOS_DLL"));
const DOS_DLL_PAGES: usize = DOS_DLL_RAW.len().div_ceil(4096);
const DOS_DLL_PADDED_LEN: usize = DOS_DLL_PAGES * 4096;

#[repr(C, align(4096))]
struct DosDllImage([u8; DOS_DLL_PADDED_LEN]);

static DOS_DLL_FALLBACK: DosDllImage = {
    let mut buf = [0u8; DOS_DLL_PADDED_LEN];
    let mut i = 0;
    while i < DOS_DLL_RAW.len() {
        buf[i] = DOS_DLL_RAW[i];
        i += 1;
    }
    DosDllImage(buf)
};

fn shared_dos_dll() -> (core::ptr::NonNull<u8>, usize) {
    use core::sync::atomic::{AtomicPtr, AtomicUsize, Ordering};
    static BACKING: AtomicPtr<u8> = AtomicPtr::new(core::ptr::null_mut());
    static PAGES: AtomicUsize = AtomicUsize::new(0);
    let ptr = BACKING.load(Ordering::Acquire);
    if !ptr.is_null() {
        return (core::ptr::NonNull::new(ptr).unwrap(), PAGES.load(Ordering::Acquire));
    }
    if let Some(bytes) = load_vfs_dos_image("DOS.DLL")
        && !bytes.is_empty()
        && bytes.len() <= 0x0080_0000
    {
        let pages = bytes.len().div_ceil(4096);
        let alloc = crate::kernel::phys_mm::alloc_shared_pages(pages);
        unsafe {
            core::ptr::write_bytes(alloc.as_ptr(), 0, pages * 4096);
            core::ptr::copy_nonoverlapping(bytes.as_ptr(), alloc.as_ptr(), bytes.len());
        }
        PAGES.store(pages, Ordering::Release);
        let chosen = match BACKING.compare_exchange(core::ptr::null_mut(), alloc.as_ptr(), Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => alloc,
            Err(existing) => core::ptr::NonNull::new(existing).unwrap(),
        };
        return (chosen, PAGES.load(Ordering::Acquire));
    }
    #[cfg(target_arch = "x86")]
    {
        PAGES.store(DOS_DLL_PAGES, Ordering::Release);
        let ptr = DOS_DLL_FALLBACK.0.as_ptr() as *mut u8;
        let _ = BACKING.compare_exchange(core::ptr::null_mut(), ptr, Ordering::AcqRel, Ordering::Acquire);
        (core::ptr::NonNull::new(BACKING.load(Ordering::Acquire)).unwrap(), PAGES.load(Ordering::Acquire))
    }
    #[cfg(not(target_arch = "x86"))]
    {
        let alloc = crate::kernel::phys_mm::alloc_shared_pages(DOS_DLL_PAGES);
        unsafe {
            core::ptr::copy_nonoverlapping(DOS_DLL_FALLBACK.0.as_ptr(), alloc.as_ptr(), DOS_DLL_PADDED_LEN);
        }
        PAGES.store(DOS_DLL_PAGES, Ordering::Release);
        let chosen = match BACKING.compare_exchange(core::ptr::null_mut(), alloc.as_ptr(), Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => alloc,
            Err(existing) => core::ptr::NonNull::new(existing).unwrap(),
        };
        (chosen, PAGES.load(Ordering::Acquire))
    }
}

pub(in crate::kernel::dos) fn setup_ivt<A: crate::Core>(machine: &mut A, regs: &mut Regs) {
    // Load shared 64 KiB BIOS.ROM and 32-bit DOS.DLL (from RETROOS/ in VFS, or fallback).
    let rom_ptr = shared_bios_rom_ptr();
    debug_assert_eq!(rom_header_u16(rom_ptr, 0), 0xB105, "BIOS.ROM magic mismatch");
    let (dll_ptr, dll_pages) = shared_dos_dll();
    let dll_vpage = (crate::kernel::dos::mode_transitions::DPMI_HOST_BASE as usize) / 4096;
    unsafe {
        crate::kernel::platform::map_shared_ro_pages(machine, dll_vpage, dll_ptr, dll_pages);
    }
    let dll_data_base = crate::kernel::dos::mode_transitions::DOS_DLL_DATA_BASE;
    let dll_data_pages = crate::kernel::dos::mode_transitions::DOS_DLL_DATA_PAGES;
    crate::kernel::memory::fresh(machine, (dll_data_base as usize) / 4096, dll_data_pages);
    machine.write::<u32>(dos_abi::DLL_SP_ADDR as u64, dll_data_base + (dll_data_pages as u32) * 4096);
    machine.write::<u32>(
        dos_abi::DLL_CDROM_HEADER_ADDR as u64,
        LOW_MEM_BASE + core::mem::offset_of!(LowMem, cdrom_header) as u32,
    );
    machine.write::<u32>(
        dos_abi::DLL_INDOS_FLAG_ADDR as u64,
        LOW_MEM_BASE + core::mem::offset_of!(LowMem, boot_psp) as u32 + INDOS_FLAG_OFFSET as u32,
    );
    machine.write::<u32>(
        dos_abi::DLL_LOL_ADDR as u64,
        LOW_MEM_BASE + core::mem::offset_of!(LowMem, lol) as u32,
    );

    reset_pm_vectors_mem(machine);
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
        (0x11u8, rom_header_u16(rom_ptr, 1)),
        (0x12u8, rom_header_u16(rom_ptr, 2)),
        (0x16u8, rom_header_u16(rom_ptr, 3)),
        (0x1Au8, rom_header_u16(rom_ptr, 4)),
        (0x1Cu8, ROM_IRET_OFF),
        (0x21u8, dos_abi::ROM_VM86_INT21_OFF),
        (0x28u8, ROM_IRET_OFF),
        (0x2Fu8, dos_abi::ROM_VM86_INT2F_OFF),
        (0x4Bu8, ROM_IRET_OFF),
    ] {
        write_u16(machine, 0, (int_num as u32) * 4, off);
        write_u16(machine, 0, (int_num as u32) * 4 + 2, ROM_SEG);
    }

    // Hook the DOS/BIOS soft INTs we still intercept directly in the kernel
    // ROM trap table (`0xF000:FE70 + int_num`).
    for &int_num in &[0x13u8, 0x20, 0x25, 0x26, 0x29, 0x2E, 0x33, 0x67, 0x7A] {
        write_u16(machine, 0, (int_num as u32) * 4, vector_slot_off(int_num));
        write_u16(machine, 0, (int_num as u32) * 4 + 2, ROM_SEG);
    }

    setup_lol_sft(machine, regs);
    xms::initialize_uma();

    // Force NumLock OFF in the BIOS keyboard-flags byte (40:17 bit 5). The
    // grey arrow keys are E0-stripped down to their numpad twins (Up == 0x48
    // == numpad-8) before the BIOS sees them, so with NumLock on the BIOS
    // renders them as digits ('8'/'2') instead of navigation — and a laptop
    // keyboard may have no NumLock key to clear it. 86box boots NumLock on;
    // QEMU/Bochs boot it off, which is why arrows worked there.
    let kbd_flags = crate::kernel::dos::Bda::keyboard_flags(machine) & !0x20;
    crate::kernel::dos::Bda::set_keyboard_flags(machine, kbd_flags);
}

fn setup_lol_sft<A: crate::Core>(machine: &mut A, _regs: &mut Regs) {
    let sft_addr = LOW_MEM_BASE + core::mem::offset_of!(LowMem, sft) as u32;
    let cds_addr = LOW_MEM_BASE + core::mem::offset_of!(LowMem, cds) as u32;
    let cdrom_header_addr = LOW_MEM_BASE + core::mem::offset_of!(LowMem, cdrom_header) as u32;
    let cdrom_retf_addr = LOW_MEM_BASE + core::mem::offset_of!(LowMem, cdrom_retf) as u32;
    let boot_seg = ((LOW_MEM_BASE + core::mem::offset_of!(LowMem, boot_psp) as u32) >> 4) as u16;

    // Bootstrap sentinel PSP: self-referencing parent_psp terminates any
    // PSP[0x16] walk, env_seg = 0 (env defaults live in MASTER_ENV
    // const, not on the chain). The cmdline area at 0x80+ is otherwise
    // unused and gives us a permanent zero byte at the INDOS-flag offset.
    Psp::store(machine, boot_seg, Psp {
        int_20: [0xCD, 0x20],
        top_of_mem: 0xA000,
        parent_psp: boot_seg,         // self-ref terminates the parent chain
        env_seg: 0,
        ..Default::default()
    });

    let last_drive = dfs::last_drive();
    let lol = Lol {
        sft_off: (sft_addr & 0xF) as u16,
        sft_seg: (sft_addr >> 4) as u16,
        cds_off: (cds_addr & 0xF) as u16,
        cds_seg: (cds_addr >> 4) as u16,
        block_devs: 2,
        last_drive,
        ..Default::default()
    };
    machine.write::<Lol>((lm_field(core::mem::offset_of!(LowMem, lol))) as u64, lol);

    // SFT header: end-of-chain link, entry count + zeroed entries; then
    // pre-populate stdin/stdout/stderr as character devices.
    let mut sft = Sft { next: 0xFFFF_FFFF, count: SFT_ENTRIES as u16, ..Default::default() };
    for fd in 0..3 {
        sft.entries[fd] = SftEntry {
            refcount: 1,
            device_info: if fd == 0 { 0x81 } else { 0x82 },
            ..Default::default()
        };
    }
    machine.write::<Sft>((lm_field(core::mem::offset_of!(LowMem, sft))) as u64, sft);

    // CDS: C: is the data disk, D: the hot-swappable CD-ROM; other drives follow configured mounts.
    // Programs such as Dos Navigator read this table directly rather than
    // deriving drive validity from AH=0Eh, so it must agree with DFS.
    let mk = |drive_letter: u8| -> CdsEntry {
        let mut e = CdsEntry::default();
        e.path[0] = drive_letter;
        e.path[1] = b':';
        e.path[2] = b'\\';
        e.flags = 0x4000;
        e.backslash_off = 2;
        e
    };
    let mut cds = [(); NUM_DRIVES as usize].map(|_| CdsEntry::default());
    // A:/B: are valid drives with or without media (MS-DOS binds letters to
    // drive units, not disks); an empty slot errors at access time instead.
    cds[0] = mk(b'A');
    cds[1] = mk(b'B');
    cds[2] = mk(b'C');
    cds[3] = mk(b'D');
    for letter in b'E'..=b'L' {
        if dfs::drive_available(letter) {
            cds[usize::from(letter - b'A')] = mk(letter);
        }
    }
    machine.write::<[CdsEntry; NUM_DRIVES as usize]>((lm_field(core::mem::offset_of!(LowMem, cds))) as u64, cds);

    // Diskette parameter table (1.44M defaults: 512-byte sectors, 18 spt,
    // conventional step/settle timings), pointed at by IVT 1Eh per BIOS
    // convention and returned by INT 13h AH=08h in ES:DI.
    let ddpt_addr = LOW_MEM_BASE + core::mem::offset_of!(LowMem, ddpt) as u32;
    machine.write::<[u8; 11]>(
        ddpt_addr as u64,
        [0xAF, 0x02, 0x25, 0x02, 18, 0x1B, 0xFF, 0x6C, 0xF6, 0x0F, 0x08],
    );
    write_u16(machine, 0, 0x1E * 4, (ddpt_addr & 0xF) as u16);
    write_u16(machine, 0, 0x1E * 4 + 2, (ddpt_addr >> 4) as u16);

    // MSCDEX 1501h exposes this header. The two request entry offsets are
    // valid far-call targets even before the full device request API exists.
    let header_segment_base = cdrom_header_addr & !0xF;
    let retf_off = (cdrom_retf_addr - header_segment_base) as u16;
    machine.write::<CdromDeviceHeader>(
        cdrom_header_addr as u64,
        CdromDeviceHeader {
            next: u32::MAX,
            attributes: 0xC800, // character, IOCTL, open/close, CD-ROM
            strategy: retf_off,
            interrupt: retf_off,
            name: *b"MSCD001 ",
            reserved: 0,
            drive_letter: 4, // DOS block-device numbering: D: == 4
            subunits: 1,
        },
    );
    machine.write::<u8>(cdrom_retf_addr as u64, 0xCB);
}

/// Linear address of `LowMem.sft.entries[handle]`.
#[inline]
fn sft_entry_addr(handle: usize) -> usize {
    lm_field(core::mem::offset_of!(LowMem, sft) + core::mem::offset_of!(Sft, entries)
        + handle * core::mem::size_of::<SftEntry>())
}

/// Populate SFT entry for a newly opened file handle.
pub(super) fn sft_set_file<A: crate::Core>(machine: &mut A, handle: u16, size: u32) {
    if handle as usize >= SFT_ENTRIES { return; }
    machine.write::<SftEntry>((sft_entry_addr(handle as usize)) as u64, SftEntry {
        refcount: 1,
        attribute: 0x20,    // archive
        time: 0x6000,       // 12:00:00
        date: 0x5C76,       // 2026-03-22
        size,
        ..Default::default()
    });
}

/// Publish the DFS drive mount table, `current_drive`, and per-drive CWDs into
/// `DOS_DLL_DATA_BASE` so `DOS.DLL` owns path resolution in Ring 3.
pub(crate) fn publish_dfs_to_dll<A: crate::Core>(
    machine: &mut A,
    dfs_state: &dfs::DfsState,
) {
    machine.write::<u8>(dos_abi::DLL_CURRENT_DRIVE_ADDR as u64, b'A' + dfs_state.current_drive_number());
    machine.write::<u8>(dos_abi::DLL_LAST_DRIVE_ADDR as u64, dfs::last_drive());
    let c_root = dfs::c_root();
    for i in 0..dos_abi::DLL_DRIVE_COUNT {
        let letter = b'A' + i as u8;
        let slot_addr = (dos_abi::DLL_DRIVE_PREFIXES_ADDR + (i as u32) * dos_abi::DLL_DRIVE_PREFIX_STRIDE) as u64;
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

        let cwd_addr = (dos_abi::DLL_DRIVE_CWDS_ADDR + (i as u32) * dos_abi::DLL_DRIVE_CWD_STRIDE) as u64;
        let mut cwd_buf = [0u8; 64];
        if let Some(cwd) = dfs_state.get_cwd_for(letter) {
            let n = cwd.len().min(63);
            cwd_buf[..n].copy_from_slice(&cwd[..n]);
        }
        machine.copy_to(cwd_addr, &cwd_buf);
    }
}

/// Sync `current_drive` and per-drive CWDs from `DOS_DLL_DATA_BASE` back into
/// `dos.dfs` before kernel fallback handlers (e.g. `AH=4Bh` EXEC, `AH=71h` LFN).
pub(crate) fn sync_dfs_from_dll<A: crate::Core>(
    machine: &A,
    dfs_state: &mut dfs::DfsState,
) {
    let drv = machine.read::<u8>(dos_abi::DLL_CURRENT_DRIVE_ADDR as u64);
    if (b'A'..=b'L').contains(&drv) {
        let _ = dfs_state.select_drive(drv);
    }
    for i in 0..dos_abi::DLL_DRIVE_COUNT {
        let letter = b'A' + i as u8;
        let cwd_addr = (dos_abi::DLL_DRIVE_CWDS_ADDR + (i as u32) * dos_abi::DLL_DRIVE_CWD_STRIDE) as u64;
        let mut cwd_buf = [0u8; 64];
        machine.copy_from(cwd_addr, &mut cwd_buf);
        let len = cwd_buf.iter().position(|&b| b == 0).unwrap_or(63);
        dfs_state.set_cwd_for_drive(letter, &cwd_buf[..len]);
    }
}

/// Clear SFT entry when a file handle is closed.
pub(super) fn sft_clear<A: crate::Core>(machine: &mut A, handle: u16) {
    if handle as usize >= SFT_ENTRIES { return; }
    machine.write::<u16>((sft_entry_addr(handle as usize) + core::mem::offset_of!(SftEntry, refcount)) as u64, 0);
}
