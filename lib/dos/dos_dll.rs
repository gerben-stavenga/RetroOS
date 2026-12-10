//! 32-bit flat Ring-3 DOS/DPMI personality DLL for RetroOS.
//!
//! Mapped shared RO+X at `0xBF00_0000` (with 16 KiB per-process private RW
//! stack/state at `0xBF80_0000..0xBF80_3FFF`).
//!
//! - Page 0 (`0xBF00_0000..0xBF00_0FFF`) is entered via `USER_INT_SEL` (`LDT[7]`,
//!   base `0xBF00_0000`, `D=1`) so global Ring-3 IDT trap gates (`v * 8`) and
//!   PM16 clients (`BC.EXE` `call far`/`jmp far`/`iretw` to `< 0x1000`) work
//!   unchanged.
//! - All Rust handlers (`0xBF00_1000..`) run in flat 32-bit mode (`CS = USER_CS = 0x23`,
//!   `DS = ES = SS = GS = USER_DS = 0x2B`, base 0, limit 4 GiB) on the DLL's
//!   private flat stack (`0xBF80_0000..0xBF80_4000`), with full `.rodata`, jump
//!   tables, and direct flat access to the entire 3 GiB user address space
//!   (IVT, BDA, conventional RAM, VGA, DPMI extended memory, and `mmap`'d files).

#![no_std]
#![no_main]

extern crate alloc;

mod audio;
mod burst;
mod dfs;
mod disk;
mod extmem;
mod exc;
mod gp;
mod heap;
mod ipx;
mod irq;
mod voodoo;
mod lfn;
mod loader;
mod uart;
mod video;
mod vif;

use core::arch::{asm, naked_asm};
use crate::irq::{dos_data, exc_ctx_addr};
use dos_abi::{
    DLL_CB_RET_OFF, DLL_CHAIN_INT21_OFF, DLL_EXC_RET_V09_OFF, DLL_EXC_RET_V10_OFF,
    DLL_MOUSE_STATE_ADDR, DLL_PSP_CACHE_SLOTS, DLL_RETF32_OFF as DPMI_RETF32_OFF,
    DPMI_ACTIVE_FRAME, DPMI_CLIENT_USE32, DPMI_JMP_OFF, DPMI_JMP_SEL, DPMI_RM_SP,
    DPMI_TOGGLE_STACK_TOP, FAST_FILE_MAP_BASE, FAST_FILE_MAX, HOST_STACK_PM16_SEL,
    HOST_STACK_PM32_SEL, LOW_MEM_SEL, MAX_CALLBACKS, ROM_BOOT_ENTER_16_OFF, ROM_CB_BASE_OFF,
    ROM_CB_RET_16_OFF, ROM_CB_STRIDE, ROM_COUNTRY_UPCASE_OFF, ROM_FROM_DLL_16_OFF,
    ROM_IPX_ESR_IRET_OFF, ROM_IPX_ESR_RETF_OFF, ROM_RAW_PM_TO_RM_OFF, ROM_RAW_RM_TO_PM_OFF,
    ROM_RETF16_OFF, ROM_RM_CALL_16_OFF, ROM_SEG, ROM_SEL, ROM_VEC_OFF, ROM_VM86_DPMI_ENTER_OFF,
    ROM_VM86_XMS_OFF, SharedMouseState, USER_CS, USER_DS, USER_INT_SEL, VGA_USER_REGS_BASE,
    VGA_USER_VRAM_BASE,
};

static mut LDT_SHADOW: [u64; 8192] = [0; 8192];
static mut LDT_ALLOC: [u32; 256] = [0; 256];
static mut CB_DEPTH: u32 = 0;
static mut CB_STACK: [(u32, u16); 8] = [(0, 0); 8];
static mut VERIFY_FLAG: u8 = 0;
static mut UMB_LINK: u16 = 0;

#[inline]
fn overlaps_trapped_vga(addr: u32, len: u32) -> bool {
    if len == 0 {
        return false;
    }
    let end = addr.saturating_add(len);
    if end <= 0xA0000 || addr >= 0xB0000 {
        return false;
    }
    let vga_regs = unsafe { &*(VGA_USER_REGS_BASE as *const planar::Registers) };
    let bits = vga_regs.trap_mode_bits.get();
    (bits & 0xFF) == 0xA0 && ((bits >> 8) & 0xFF) >= 0xB0
}

#[inline(never)]
fn write_dos_linear(dst: u32, src: &[u8]) {
    let len = src.len() as u32;
    if !overlaps_trapped_vga(dst, len) {
        unsafe { core::ptr::copy_nonoverlapping(src.as_ptr(), dst as *mut u8, src.len()) };
        return;
    }
    let vga_regs = unsafe { &*(VGA_USER_REGS_BASE as *const planar::Registers) };
    let planes = planar::Memory::from_bytes(unsafe {
        core::slice::from_raw_parts(
            VGA_USER_VRAM_BASE as *const core::sync::atomic::AtomicU8,
            4 * 65536,
        )
    });
    for (i, &b) in src.iter().enumerate() {
        let a = dst.wrapping_add(i as u32);
        if (0xA0000..0xB0000).contains(&a) {
            vga_regs.write(planes, (a - 0xA0000) as usize, b);
        } else {
            unsafe { flat_write_u8(a, b) };
        }
    }
}

#[inline(never)]
fn read_dos_linear(src: u32, dst: &mut [u8]) {
    let len = dst.len() as u32;
    if !overlaps_trapped_vga(src, len) {
        unsafe { core::ptr::copy_nonoverlapping(src as *const u8, dst.as_mut_ptr(), dst.len()) };
        return;
    }
    let vga_regs = unsafe { &*(VGA_USER_REGS_BASE as *const planar::Registers) };
    let planes = planar::Memory::from_bytes(unsafe {
        core::slice::from_raw_parts(
            VGA_USER_VRAM_BASE as *const core::sync::atomic::AtomicU8,
            4 * 65536,
        )
    });
    for (i, slot) in dst.iter_mut().enumerate() {
        let a = src.wrapping_add(i as u32);
        if (0xA0000..0xB0000).contains(&a) {
            *slot = vga_regs.read(planes, (a - 0xA0000) as usize);
        } else {
            *slot = unsafe { flat_read_u8(a) };
        }
    }
}

pub(crate) struct FlatMcbMem;

impl dos_abi::mcb::McbMem for FlatMcbMem {
    #[inline(always)]
    fn read_u8(&self, linear: u32) -> u8 { unsafe { flat_read_u8(linear) } }
    #[inline(always)]
    fn read_u16(&self, linear: u32) -> u16 { unsafe { flat_read_u16(linear) } }
    #[inline(always)]
    fn write_u8(&mut self, linear: u32, val: u8) { unsafe { flat_write_u8(linear, val) } }
    #[inline(always)]
    fn write_u16(&mut self, linear: u32, val: u16) { unsafe { flat_write_u16(linear, val) } }
}

/// Fixed BDA low-memory addresses (accessed directly via flat pointers in `USER_DS`).
const BDA_KB_FLAGS: u32 = 0x0417;
const BDA_KB_HEAD: u32 = 0x041A;
const BDA_KB_TAIL: u32 = 0x041C;
const BDA_KB_RING_FIRST: u16 = 0x001E;
const BDA_KB_RING_END: u16 = 0x003E;
const BDA_TICK_COUNT: u32 = 0x046C;

/// EFLAGS bits.
pub(crate) const EFLAGS_CF: u32 = 1 << 0;
const EFLAGS_ZF: u32 = 1 << 6;

/// Per-nesting RM stack slice reserved below `RmCallFrame` (1024 bytes).
const RM_CALL_NEST_RESERVE: u16 = 1024;

/// 56-byte register frame pushed on top of the CPU's 32-bit IRET frame.
#[repr(C)]
struct TrapFrame {
    gs: u16,
    fs: u16,
    es: u16,
    ds: u16,
    edi: u32,
    esi: u32,
    ebp: u32,
    esp_dummy: u32,
    ebx: u32,
    edx: u32,
    ecx: u32,
    eax: u32,
    vector: u32,
    eip: u32,
    cs: u32,
    eflags: u32,
}

/// Same register prefix followed by a 6-byte 16-bit PM16 IRET frame.
#[repr(C, packed)]
pub(crate) struct TrapFrame16 {
    pub(crate) gs: u16,
    pub(crate) fs: u16,
    pub(crate) es: u16,
    pub(crate) ds: u16,
    pub(crate) edi: u32,
    pub(crate) esi: u32,
    pub(crate) ebp: u32,
    pub(crate) esp_dummy: u32,
    pub(crate) ebx: u32,
    pub(crate) edx: u32,
    pub(crate) ecx: u32,
    pub(crate) eax: u32,
    pub(crate) vector: u32,
    pub(crate) ip: u16,
    pub(crate) cs: u16,
    pub(crate) flags: u16,
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {
        unsafe { asm!("ud2", options(noreturn)) };
    }
}

#[inline(always)]
pub(crate) unsafe fn flat_read_u8(addr: u32) -> u8 {
    unsafe { core::ptr::read_volatile(addr as *const u8) }
}

#[inline(always)]
pub(crate) unsafe fn flat_write_u8(addr: u32, val: u8) {
    unsafe { core::ptr::write_volatile(addr as *mut u8, val) }
}

#[inline(always)]
pub(crate) unsafe fn flat_read_u16(addr: u32) -> u16 {
    unsafe { core::ptr::read_volatile(addr as *const u16) }
}

#[inline(always)]
pub(crate) unsafe fn flat_write_u16(addr: u32, val: u16) {
    unsafe { core::ptr::write_volatile(addr as *mut u16, val) }
}

#[inline(always)]
pub(crate) unsafe fn flat_read_u32(addr: u32) -> u32 {
    unsafe { core::ptr::read_volatile(addr as *const u32) }
}

#[inline(always)]
pub(crate) unsafe fn flat_write_u32(addr: u32, val: u32) {
    unsafe { core::ptr::write_volatile(addr as *mut u32, val) }
}

/// Copy `len` bytes from `src_sel:src_off` into flat address `dst_flat`.
#[inline(always)]
unsafe fn copy_sel_to_flat(src_sel: u16, src_off: u32, dst_flat: u32, len: u32) {
    unsafe {
        asm!(
            "push esi",
            "push ds",
            "mov esi, {src_off:e}",
            "mov ds, ax",
            "rep movsb",
            "pop ds",
            "pop esi",
            in("ax") src_sel,
            src_off = in(reg) src_off,
            inout("edi") dst_flat => _,
            inout("ecx") len => _,
            options(preserves_flags),
        );
    }
}

/// Resolve a protected-mode `sel:off..off+len` range to a flat linear address
/// when `sel` is a valid present expand-up data segment below `FAST_FILE_MAP_BASE`.
fn sel_flat_range(sel: u16, off: u32, len: u32) -> Option<u32> {
    if sel == USER_DS {
        let end = (off as u64).checked_add(len as u64)?;
        return (end <= FAST_FILE_MAP_BASE as u64).then_some(off);
    }
    if sel & 4 == 0 {
        return None;
    }
    let desc = ldt_read_sel(sel)?;
    // Must be present, non-system, writable expand-up data segment
    // (P=1, S=1, code=0, expand-down=0, writable=1).
    if (desc & (1u64 << 47)) == 0
        || (desc & (1u64 << 44)) == 0
        || (desc & (3u64 << 42)) != 0
        || (desc & (1u64 << 41)) == 0
    {
        return None;
    }
    let base = (((desc >> 16) & 0xFFFF)
        | (((desc >> 32) & 0xFF) << 16)
        | (((desc >> 56) & 0xFF) << 24)) as u32;
    let raw_limit = ((desc & 0xFFFF) | (((desc >> 48) & 0xF) << 16)) as u32;
    let limit = if (desc & (1u64 << 55)) != 0 {
        (raw_limit << 12) | 0xFFF
    } else {
        raw_limit
    };
    let end_off = (off as u64).checked_add(len as u64)?;
    if end_off > (limit as u64) + 1 {
        return None;
    }
    let flat_start = (base as u64).checked_add(off as u64)?;
    let flat_end = flat_start.checked_add(len as u64)?;
    if flat_end <= FAST_FILE_MAP_BASE as u64 {
        Some(flat_start as u32)
    } else {
        None
    }
}

/// Copy `len` bytes from flat address `src_flat` into `dst_sel:dst_off`.
#[inline(always)]
pub(crate) unsafe fn copy_flat_to_sel(src_flat: u32, dst_sel: u16, dst_off: u32, len: u32) {
    unsafe {
        asm!(
            "push esi",
            "push es",
            "mov esi, {src_flat:e}",
            "mov es, ax",
            "rep movsb",
            "pop es",
            "pop esi",
            in("ax") dst_sel,
            src_flat = in(reg) src_flat,
            inout("edi") dst_off => _,
            inout("ecx") len => _,
            options(preserves_flags),
        );
    }
}

#[inline(always)]
pub(crate) unsafe fn sel_read_u8(sel: u16, off: u32) -> u8 {
    let val: u8;
    unsafe {
        asm!(
            "push es",
            "mov es, ax",
            "mov al, byte ptr es:[{off:e}]",
            "pop es",
            in("ax") sel,
            off = in(reg) off,
            lateout("al") val,
            options(preserves_flags),
        );
    }
    val
}

#[inline(always)]
pub(crate) unsafe fn sel_write_u8(sel: u16, off: u32, val: u8) {
    unsafe {
        asm!(
            "push es",
            "mov es, ax",
            "mov byte ptr es:[{off:e}], dl",
            "pop es",
            in("ax") sel,
            in("dl") val,
            off = in(reg) off,
            options(preserves_flags),
        );
    }
}

// ============================================================================
// Page 0 (`0xBF00_0000..0xBF00_0FFF`, entered via `USER_INT_SEL`, offsets < 0x1000)
// ============================================================================

/// 256 × 8-byte entry stubs at `USER_INT_SEL : (v * 8)`.
#[unsafe(naked)]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.vectors")]
pub unsafe extern "C" fn dpmi_vec_table() {
    naked_asm!(
        ".set idx, 0",
        ".rept 256",
        "    .byte 0x6A, idx",
        "    jmp {common}",
        "    .balign 8, 0x90",
        "    .set idx, idx + 1",
        ".endr",
        common = sym dpmi_vec_common,
    );
}

/// Fixed offset `0x0800`: fallback `int3` for unhooked non-specialized vectors.
#[unsafe(naked)]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.fallback")]
unsafe extern "C" fn dpmi_vec_fallback() {
    naked_asm!("int3", "nop", "nop", "nop");
}

/// Fixed offset `0x0804`: fallback `int3` for chained default BIOS handlers.
#[unsafe(naked)]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.chain_fallback")]
unsafe extern "C" fn dpmi_chain_fallback() {
    naked_asm!("int3", "nop", "nop", "nop");
}

/// Fixed offset `0x0808`: 6 × 8-byte chainable default BIOS/DOS handlers.
#[unsafe(naked)]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.chain_table")]
unsafe extern "C" fn dpmi_chain_table() {
    naked_asm!(
        ".byte 0x6A, 0x16", "jmp {chain}", ".balign 8, 0x90", // 0x0808
        ".byte 0x6A, 0x1A", "jmp {chain}", ".balign 8, 0x90", // 0x0810
        ".byte 0x6A, 0x1C", "jmp {chain}", ".balign 8, 0x90", // 0x0818
        ".byte 0x6A, 0x28", "jmp {chain}", ".balign 8, 0x90", // 0x0820
        ".byte 0x6A, 0x4B", "jmp {chain}", ".balign 8, 0x90", // 0x0828
        ".byte 0x6A, 0x21", "jmp {chain}", ".balign 8, 0x90", // 0x0830
        chain = sym dpmi_chain_common,
    );
}

/// Fixed offset `0x0830`: 32-bit `retf` for `0305h` PM32 state save/restore.
#[unsafe(naked)]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.retf32")]
unsafe extern "C" fn dpmi_retf32() {
    naked_asm!("retf");
}

/// Fixed offset `0x0838`: entry from `rm_bridge` (`rm_raw_rm_to_pm`) -> flat `USER_CS`.
#[unsafe(naked)]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.raw_rm_to_pm")]
unsafe extern "C" fn dpmi_raw_rm_to_pm_entry() {
    naked_asm!(
        ".byte 0xEA",
        ".long {target}",
        ".word {user_cs}",
        target = sym dpmi_raw_rm_to_pm_32,
        user_cs = const USER_CS,
    );
}

/// Fixed offset `0x0848`: entry from `rm_bridge` (`rm_call_ret_16`) -> flat `USER_CS`.
#[unsafe(naked)]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.rm_call_done")]
unsafe extern "C" fn dpmi_rm_call_done_entry() {
    naked_asm!(
        ".byte 0xEA",
        ".long {target}",
        ".word {user_cs}",
        target = sym dpmi_rm_call_done_32,
        user_cs = const USER_CS,
    );
}

/// Fixed offset `0x0850`: entry from `rm_bridge` (`rm_to_dll_16`) -> flat `USER_CS`.
#[unsafe(naked)]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.vm86_entry")]
unsafe extern "C" fn dos_vm86_entry() {
    naked_asm!(
        ".byte 0xEA",
        ".long {target}",
        ".word {user_cs}",
        target = sym dos_vm86_32,
        user_cs = const USER_CS,
    );
}

/// Fixed offset `0x0858`: flat `USER_CS` entry for Win16 `INT 21h` / `INT 2Fh`.
/// Expects `[vector: u32, EIP: u32, CS: u32, EFLAGS: u32]` on the caller's stack.
#[unsafe(naked)]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.win16_entry")]
unsafe extern "C" fn dll_win16_entry() {
    naked_asm!(
        "jmp {rust_entry}",
        rust_entry = sym dpmi_rust_entry,
    );
}

/// Fixed offset `0x0860`: DPMI `0303h` RM callback entry from `rm_cb_to_dll_16`.
#[unsafe(naked)]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.cb_entry")]
unsafe extern "C" fn dos_cb_entry() {
    naked_asm!(
        ".byte 0xEA",
        ".long {target}",
        ".word {user_cs}",
        target = sym dos_cb_entry_32,
        user_cs = const USER_CS,
    );
}

/// Fixed offset `0x0868`: DPMI `0303h` PM callback `IRET` return target.
#[unsafe(naked)]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.cb_ret")]
unsafe extern "C" fn dos_cb_ret() {
    naked_asm!(
        ".byte 0xEA",
        ".long {target}",
        ".word {user_cs}",
        target = sym dos_cb_ret_32,
        user_cs = const USER_CS,
    );
}

/// Fixed offset `0x0870`: Ring-0 → Ring-3 DPMI exception dispatch entry (in `USER_CS`).
#[unsafe(naked)]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.exc_entry")]
unsafe extern "C" fn dos_exc_entry() {
    naked_asm!(
        "jmp {target}",
        target = sym dos_exc_entry_32,
    );
}

/// Fixed offset `0x0878`: DPMI 0.9 exception handler `RETF` target (`USER_INT_SEL:0x0878`).
#[unsafe(naked)]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.exc_ret_v09")]
unsafe extern "C" fn dos_exc_ret_v09() {
    naked_asm!(
        ".byte 0xEA",
        ".long {target}",
        ".word {user_cs}",
        target = sym dos_exc_ret_v09_32,
        user_cs = const USER_CS,
    );
}

/// Fixed offset `0x0880`: DPMI 1.0 exception handler `ADD ESP, 0x20; RETF` target.
#[unsafe(naked)]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.exc_ret_v10")]
unsafe extern "C" fn dos_exc_ret_v10() {
    naked_asm!(
        ".byte 0xEA",
        ".long {target}",
        ".word {user_cs}",
        target = sym dos_exc_ret_v10_32,
        user_cs = const USER_CS,
    );
}

/// Fixed offset `0x0FE0`: Ring-3 direct `#PF` planar VGA handler (`CS = USER_CS`).
#[unsafe(naked)]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.user_pf_entry")]
unsafe extern "C" fn dos_user_pf_entry() {
    naked_asm!(
        "cld",
        "jmp {target}",
        target = sym burst::dos_user_pf_run,
    );
}

/// Fixed offset `0x0888`: Ring-3 DOS boot handoff entry (`CS = USER_CS`).
#[unsafe(naked)]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.boot_entry")]
unsafe extern "C" fn dos_boot_entry() {
    naked_asm!(
        "jmp {target}",
        target = sym dos_boot_entry_32,
    );
}

#[unsafe(naked)]
#[unsafe(no_mangle)]
unsafe extern "C" fn dos_boot_entry_32() {
    naked_asm!(
        "mov esp, dword ptr [{dll_sp}]",
        "sub esp, 24",
        "cld",
        "push esp",
        "call {boot_load}",
        "add esp, 4",
        "mov eax, dword ptr [esp + 0]",
        "mov edx, dword ptr [esp + 4]",
        "mov ebx, dword ptr [esp + 8]",
        "mov esi, dword ptr [esp + 12]",
        "mov edi, dword ptr [esp + 16]",
        "mov cx, {low_mem_sel}",
        "mov ds, cx",
        "mov es, cx",
        "mov ss, cx",
        "mov esp, {toggle_top}",
        "push {rom_sel}",
        "push {boot_enter}",
        "retf",
        dll_sp = sym crate::irq::DOS_DATA,
        boot_load = sym loader::boot_load,
        low_mem_sel = const LOW_MEM_SEL,
        toggle_top = const DPMI_TOGGLE_STACK_TOP,
        rom_sel = const ROM_SEL,
        boot_enter = const ROM_BOOT_ENTER_16_OFF,
    );
}

/// Fast Ring-3 vector dispatcher reached from `dpmi_vec_table[v]` (in `USER_INT_SEL`).
#[unsafe(naked)]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.entry")]
unsafe extern "C" fn dpmi_vec_common() {
    naked_asm!(
        "pushfd",
        "push eax",
        "push edx",
        "push ebp",
        "mov eax, gs",
        "push eax",
        "mov ax, ss",
        "lar eax, eax",
        "test eax, 0x00400000",
        "mov ebp, esp",
        "jnz 1f",
        "movzx ebp, sp",
        "1:",
        "mov ax, {user_ds}",
        "mov gs, ax",
        "movzx eax, byte ptr ss:[ebp + 20]",
        "cmp eax, 0x31",
        "je 6f",
        "movzx edx, word ptr gs:[{pm_vectors} + eax * 8 + 4]",
        "cmp edx, {rom_sel}",
        "je 6f",
        "cmp edx, {user_int_sel}",
        "je 6f",
        "cmp byte ptr gs:[{client_use32}], 0",
        "je 8f",

        // ── PM32 hook dispatch (0 traps) ──
        "sub esp, 4",
        "mov edx, dword ptr ss:[ebp + 0]",
        "mov dword ptr ss:[ebp - 4], edx",
        "mov edx, dword ptr ss:[ebp + 4]",
        "mov dword ptr ss:[ebp + 0], edx",
        "mov edx, dword ptr ss:[ebp + 8]",
        "mov dword ptr ss:[ebp + 4], edx",
        "mov edx, dword ptr ss:[ebp + 12]",
        "mov dword ptr ss:[ebp + 8], edx",
        "mov edx, dword ptr ss:[ebp + 16]",
        "mov dword ptr ss:[ebp + 12], edx",
        "movzx eax, byte ptr ss:[ebp + 20]",
        "mov edx, dword ptr gs:[{pm_vectors} + eax * 8]",
        "mov dword ptr ss:[ebp + 16], edx",
        "movzx edx, word ptr gs:[{pm_vectors} + eax * 8 + 4]",
        "mov dword ptr ss:[ebp + 20], edx",
        "pop eax",
        "mov gs, ax",
        "pop ebp",
        "pop edx",
        "pop eax",
        "popfd",
        "retf",

        // ── PM16 hook dispatch (0 traps) ──
        "8:",
        "sub esp, 10",
        "mov edx, dword ptr ss:[ebp + 0]",
        "mov dword ptr ss:[ebp - 10], edx",
        "mov edx, dword ptr ss:[ebp + 4]",
        "mov dword ptr ss:[ebp - 6], edx",
        "mov edx, dword ptr ss:[ebp + 8]",
        "mov dword ptr ss:[ebp - 2], edx",
        "mov edx, dword ptr ss:[ebp + 12]",
        "mov dword ptr ss:[ebp + 2], edx",
        "mov edx, dword ptr ss:[ebp + 16]",
        "mov dword ptr ss:[ebp + 6], edx",
        "movzx eax, byte ptr ss:[ebp + 20]",
        "mov edx, dword ptr gs:[{pm_vectors} + eax * 8]",
        "mov dword ptr ss:[ebp + 10], edx",
        "movzx edx, word ptr gs:[{pm_vectors} + eax * 8 + 4]",
        "mov dword ptr ss:[ebp + 14], edx",
        // `pm16_ret` is linked at `0xBF00_0xxx`; its low 16 bits are its exact offset in `USER_INT_SEL`.
        "lea eax, [{pm16_ret}]",
        "mov word ptr ss:[ebp + 18], ax",
        "mov word ptr ss:[ebp + 20], {user_int_sel}",
        "mov ax, word ptr ss:[ebp + 32]",
        "mov word ptr ss:[ebp + 22], ax",
        "pop eax",
        "mov gs, ax",
        "pop ebp",
        "pop edx",
        "pop eax",
        "popfd",
        "retf",

        // ── Ring-3 Rust handler (DPMI, BIOS/DOS fast paths, or Ring-3 RM reflection) ──
        "6:",
        "pop eax",
        "mov gs, ax",
        "pop ebp",
        "pop edx",
        "pop eax",
        "popfd",
        "jmp {rust_entry}",

        user_ds = const USER_DS,
        rom_sel = const ROM_SEL,
        user_int_sel = const USER_INT_SEL,
        pm_vectors = sym crate::irq::PM_VECTORS_DATA,
        client_use32 = const DPMI_CLIENT_USE32,
        pm16_ret = sym pm16_hook_return,
        rust_entry = sym dpmi_rust_entry,
    );
}

/// Return trampoline for PM16 hooked interrupt handlers (`IRETW` or `RETF 2`).
/// Must live in `.text.entry` (`< 0x1000` inside `USER_INT_SEL`).
#[unsafe(naked)]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.entry")]
unsafe extern "C" fn pm16_hook_return() {
    naked_asm!(
        "pushfd",
        "push eax",
        "push edx",
        "mov ax, ss",
        "lar eax, eax",
        "test eax, 0x00400000",
        "mov eax, esp",
        "jnz 1f",
        "movzx eax, sp",
        "1:",
        "mov edx, dword ptr ss:[eax + 8]",
        "and edx, 0x0CD5",
        "and dword ptr ss:[eax + 20], ~0x0CD5",
        "or dword ptr ss:[eax + 20], edx",
        "pop edx",
        "pop eax",
        "add esp, 4",
        "iretd",
    );
}

/// Transition from `USER_INT_SEL` (client stack) into flat `USER_CS`/`USER_DS`
/// on the DLL's 16 KiB private stack (`0xBF80_0000..0xBF80_4000`).
#[unsafe(naked)]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.entry")]
unsafe extern "C" fn dpmi_rust_entry() {
    naked_asm!(
        "pushad",
        "push ds",
        "push es",
        "push fs",
        "push gs",
        "mov ax, ss",
        "mov ds, ax",
        "movzx edx, ax",          // edx = client_ss
        "lar eax, eax",
        "test eax, 0x00400000",
        "mov esi, esp",           // esi = masked_sp
        "mov ebx, esp",           // ebx = raw_client_esp
        "jnz 1f",
        "movzx esi, sp",
        "1:",
        "mov ax, {user_ds}",
        "mov es, ax",
        "mov edi, dword ptr es:[{dll_sp}]",
        "sub edi, 68",
        "mov dword ptr es:[{dll_sp}], edi",
        "mov dword ptr es:[edi + 56], edx",  // client_ss
        "mov dword ptr es:[edi + 60], ebx",  // raw_client_esp
        "mov dword ptr es:[edi + 64], esi",  // masked_sp
        "cld",
        "mov ecx, 14",
        "rep movsd",                         // copy 56-byte TrapFrame onto flat DLL stack
        "sub edi, 56",
        "mov ds, ax",
        "mov fs, ax",
        "mov gs, ax",
        "mov ss, ax",
        "mov esp, edi",
        ".byte 0xEA",
        ".long {rust_flat}",
        ".word {user_cs}",
        user_ds = const USER_DS,
        user_cs = const USER_CS,
        dll_sp = sym crate::irq::DOS_DATA,
        rust_flat = sym dpmi_rust_flat,
    );
}

/// Kernel `INT 31h` fallback stub in `USER_INT_SEL` (so kernel sees `CS == DPMI_CODE_SEL`).
#[unsafe(naked)]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.entry")]
unsafe extern "C" fn dpmi_int31_fallback() {
    naked_asm!(
        "pop gs",
        "pop fs",
        "pop es",
        "pop ds",
        "popad",
        "add esp, 4",
        "int3",
        "jnc 3f",
        "push eax",
        "mov eax, ss",
        "lar eax, eax",
        "test eax, 0x00400000",
        "mov eax, esp",
        "jnz 31f",
        "movzx eax, sp",
        "31:",
        "or dword ptr ss:[eax + 12], 1",
        "pop eax",
        "iretd",
        "3:",
        "push eax",
        "mov eax, ss",
        "lar eax, eax",
        "test eax, 0x00400000",
        "mov eax, esp",
        "jnz 32f",
        "movzx eax, sp",
        "32:",
        "and dword ptr ss:[eax + 12], ~1",
        "pop eax",
        "iretd",
    );
}

/// Non-0x31 vector fallback pop stub in `USER_INT_SEL`.
#[unsafe(naked)]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.entry")]
unsafe extern "C" fn dpmi_vec_fallback_pop() {
    naked_asm!(
        "pop gs",
        "pop fs",
        "pop es",
        "pop ds",
        "popad",
        "jmp {vec_fallback}",
        vec_fallback = sym dpmi_vec_fallback,
    );
}

/// Chainable default BIOS handler entry -> switches to flat `USER_CS`/`USER_DS` stack.
#[unsafe(naked)]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.entry")]
unsafe extern "C" fn dpmi_chain_common() {
    naked_asm!(
        "pushad",
        "push ds",
        "push es",
        "push fs",
        "push gs",
        "mov ax, ss",
        "mov ds, ax",
        "movzx edx, ax",
        "lar eax, eax",
        "test eax, 0x00400000",
        "mov esi, esp",
        "mov ebx, esp",
        "jnz 1f",
        "movzx esi, sp",
        "1:",
        "mov ax, {user_ds}",
        "mov es, ax",
        "mov edi, dword ptr es:[{dll_sp}]",
        "sub edi, 68",
        "mov dword ptr es:[{dll_sp}], edi",
        "mov dword ptr es:[edi + 56], edx",
        "mov dword ptr es:[edi + 60], ebx",
        "mov dword ptr es:[edi + 64], esi",
        "cld",
        "mov ecx, 14",
        "rep movsd",
        "sub edi, 56",
        "mov ds, ax",
        "mov fs, ax",
        "mov gs, ax",
        "mov ss, ax",
        "mov esp, edi",
        ".byte 0xEA",
        ".long {chain_flat}",
        ".word {user_cs}",
        user_ds = const USER_DS,
        user_cs = const USER_CS,
        dll_sp = sym crate::irq::DOS_DATA,
        chain_flat = sym dpmi_chain_flat,
    );
}

/// Chainable default BIOS handler fallback pop stub in `USER_INT_SEL`.
#[unsafe(naked)]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.entry")]
unsafe extern "C" fn dpmi_chain_fallback_pop() {
    naked_asm!(
        "pop gs",
        "pop fs",
        "pop es",
        "pop ds",
        "popad",
        "jmp {chain_fallback}",
        chain_fallback = sym dpmi_chain_fallback,
    );
}

// ============================================================================
// Flat 32-bit DOS Personality DLL (`0xBF00_1000..`, `CS = USER_CS`, `DS = ES = SS = USER_DS`)
// ============================================================================

#[unsafe(naked)]
#[unsafe(no_mangle)]
unsafe extern "C" fn dpmi_rust_flat() {
    naked_asm!(
        // Stack: [esp+0..55]=TrapFrame, [esp+56]=client_ss, [esp+60]=raw_esp, [esp+64]=masked_sp
        "push dword ptr [esp + 64]", // arg 4: masked_sp
        "push dword ptr [esp + 64]", // arg 3: raw_client_esp
        "push dword ptr [esp + 64]", // arg 2: client_ss
        "lea eax, [esp + 12]",
        "push eax",                  // arg 1: &mut TrapFrame
        "call {dispatch}",
        "add esp, 16",
        "mov ebx, eax",              // ebx = return code (0=done, 1=int31, 2=vec, 3=rm_call)
        "cmp ebx, 3",
        "je 9f",
        // Copy updated 56-byte TrapFrame back to client_ss:masked_sp.
        "mov es, word ptr [esp + 56]",
        "mov edi, dword ptr [esp + 64]",
        "mov esi, esp",
        "cld",
        "mov ecx, 14",
        "rep movsd",
        // Release 68-byte DLL stack frame and restore client_ss:raw_client_esp.
        "mov edx, dword ptr [esp + 56]",
        "mov eax, dword ptr [esp + 60]",
        "lea ecx, [esp + 68]",
        "mov dword ptr [{dll_sp}], ecx",
        "mov ss, dx",
        "mov esp, eax",
        "test ebx, ebx",
        "jnz 2f",
        "pop gs",
        "pop fs",
        "pop es",
        "pop ds",
        "popad",
        "add esp, 4",
        "iretd",
        "2:",
        "cmp ebx, 2",
        "je 4f",
        ".byte 0xEA",
        ".long {int31_fb} - 0xBF000000",
        ".word {user_int_sel}",
        "4:",
        "cmp byte ptr [{dll_sp} + {win16_off}], 0",
        "jne 41f",
        ".byte 0xEA",
        ".long {vec_fb} - 0xBF000000",
        ".word {user_int_sel}",
        "41:",
        "jmp {vec_fb}",
        "9:",
        // `0300h..0302h`: switch to LOW_MEM_SEL : active_frame and enter 16-bit ROM `rm_call_16`.
        "mov ax, {low_mem_sel}",
        "mov ss, ax",
        "movzx esp, word ptr [{active_frame}]",
        "push {rom_sel}",
        "push {rm_call_16}",
        "retf",
        dispatch = sym dpmi_dispatch,
        dll_sp = sym crate::irq::DOS_DATA,
        win16_off = const core::mem::offset_of!(dos_abi::DosDllData, win16_mode),
        int31_fb = sym dpmi_int31_fallback,
        vec_fb = sym dpmi_vec_fallback_pop,
        user_int_sel = const USER_INT_SEL,
        low_mem_sel = const LOW_MEM_SEL,
        active_frame = const DPMI_ACTIVE_FRAME,
        rom_sel = const ROM_SEL,
        rm_call_16 = const ROM_RM_CALL_16_OFF,
    );
}

#[unsafe(naked)]
#[unsafe(no_mangle)]
unsafe extern "C" fn dpmi_chain_flat() {
    naked_asm!(
        // Stack: [esp+0..55]=TrapFrame, [esp+56]=client_ss, [esp+60]=raw_esp, [esp+64]=masked_sp
        "push dword ptr [esp + 64]", // arg 4: masked_sp
        "push dword ptr [esp + 64]", // arg 3: raw_client_esp
        "push dword ptr [esp + 64]", // arg 2: client_ss
        "lea eax, [esp + 12]",
        "push eax",                  // arg 1: frame_ptr
        "call {chain_dispatch}",
        "add esp, 16",
        "mov ebx, eax",              // 0=PM32 iretd, 1=PM16 iretw, 2=fallback, 3=rm_call
        "cmp ebx, 3",
        "je 12f",
        "mov es, word ptr [esp + 56]",
        "mov edi, dword ptr [esp + 64]",
        "mov esi, esp",
        "cld",
        "mov ecx, 14",
        "rep movsd",
        "mov edx, dword ptr [esp + 56]",
        "mov eax, dword ptr [esp + 60]",
        "lea ecx, [esp + 68]",
        "mov dword ptr [{dll_sp}], ecx",
        "mov ss, dx",
        "mov esp, eax",
        "test ebx, ebx",
        "jz 10f",
        "cmp ebx, 1",
        "je 11f",
        ".byte 0xEA",
        ".long {chain_fb} - 0xBF000000",
        ".word {user_int_sel}",
        "10:",
        "pop gs",
        "pop fs",
        "pop es",
        "pop ds",
        "popad",
        "add esp, 4",
        "iretd",
        "11:",
        "pop gs",
        "pop fs",
        "pop es",
        "pop ds",
        "popad",
        "add esp, 4",
        ".byte 0x66, 0xCF",
        "12:",
        "mov ax, {low_mem_sel}",
        "mov ss, ax",
        "movzx esp, word ptr [{active_frame}]",
        "push {rom_sel}",
        "push {rm_call_16}",
        "retf",
        chain_dispatch = sym dpmi_chain_dispatch,
        dll_sp = sym crate::irq::DOS_DATA,
        chain_fb = sym dpmi_chain_fallback_pop,
        user_int_sel = const USER_INT_SEL,
        low_mem_sel = const LOW_MEM_SEL,
        active_frame = const DPMI_ACTIVE_FRAME,
        rom_sel = const ROM_SEL,
        rm_call_16 = const ROM_RM_CALL_16_OFF,
    );
}

/// 32-bit continuation of `rm_raw_rm_to_pm` (flat `USER_CS`).
#[unsafe(naked)]
#[unsafe(no_mangle)]
unsafe extern "C" fn dpmi_raw_rm_to_pm_32() {
    naked_asm!(
        "push ebp",
        "movzx ebp, si",
        "lar ebp, ebp",
        "test ebp, 0x00400000",
        "jnz 1f",
        "movzx edi, di",
        "1:",
        "movzx ebp, dx",
        "lar ebp, ebp",
        "test ebp, 0x00400000",
        "jnz 2f",
        "movzx ebx, bx",
        "2:",
        "pop ebp",
        "mov dword ptr gs:[{jmp_off}], edi",
        "mov word ptr gs:[{jmp_sel}], si",
        "mov ds, ax",
        "mov es, cx",
        "xor eax, eax",
        "mov fs, ax",
        "mov ss, dx",
        "mov esp, ebx",
        "jmp fword ptr gs:[{jmp_off}]",
        jmp_off = const DPMI_JMP_OFF,
        jmp_sel = const DPMI_JMP_SEL,
    );
}

/// 32-bit completion of `0300h`/`0301h`/`0302h` after `rm_call_ret_16` returns to PM.
/// Entered with `CS = USER_CS`, `SS = DS = ES = GS = LOW_MEM_SEL`, `ESP = frame_sp`.
#[unsafe(naked)]
#[unsafe(no_mangle)]
unsafe extern "C" fn dpmi_rm_call_done_32() {
    naked_asm!(
        "mov eax, esp",              // eax = frame_sp (< 64 KiB)
        "mov dx, {user_ds}",
        "mov ds, dx",
        "mov es, dx",
        "mov fs, dx",
        "mov gs, dx",
        "mov ss, dx",
        "mov esp, dword ptr [{dll_sp}]",
        "cld",
        "push esp",                  // arg 2: dll_frame_ptr (68-byte saved frame)
        "push eax",                  // arg 1: frame_sp
        "call {finish}",
        "add esp, 8",
        // `finish` returns: EAX = saved_pm_esp, DX = saved_pm_ss, EDX[31:16] = finish_mode.
        "mov ss, dx",
        "mov esp, eax",
        "test edx, 0x00020000",
        "jnz 2f",
        "pop gs",
        "pop fs",
        "pop es",
        "pop ds",
        "popad",
        "add esp, 4",
        "iretd",
        "2:",
        "pop gs",
        "pop fs",
        "pop es",
        "pop ds",
        "popad",
        "add esp, 4",
        ".byte 0x66, 0xCF",
        user_ds = const USER_DS,
        dll_sp = sym crate::irq::DOS_DATA,
        finish = sym dpmi_rm_call_finish,
    );
}

/// 32-bit flat handler for VM86 software interrupts bridged via `rm_to_dll_16`.
/// Entered with `CS = USER_CS`, `DS = ES = GS = SS = USER_DS`, `BX = priv_sp`
/// (linear address of the 50-byte `TrapFrame16` on the private `SS=0` bridge stack,
/// followed by `[guest_sp: u16, guest_ss: u16]` at `+50..+54`).
#[unsafe(naked)]
#[unsafe(no_mangle)]
unsafe extern "C" fn dos_vm86_32() {
    naked_asm!(
        "movzx ebx, bx",
        "movzx edx, word ptr [ebx + 52]",
        "movzx ecx, word ptr [ebx + 50]",
        "mov eax, dword ptr [{dll_sp}]",
        "sub eax, 16",
        "mov dword ptr [{dll_sp}], eax",
        "mov esp, eax",
        "mov dword ptr [esp + 12], ebx",
        "mov dword ptr [esp + 8], ecx",
        "mov dword ptr [esp + 4], edx",
        "mov dword ptr [esp], ebx",
        "cld",
        "call {dispatch}",
        "cmp eax, 0xFFFFFFFF",
        "je 1f",
        "mov ebx, dword ptr [esp + 12]",
        "lea ecx, [esp + 16]",
        "mov dword ptr [{dll_sp}], ecx",
        "mov cx, {low_mem_sel}",
        "mov ss, cx",
        "mov esp, {toggle_top}",
        "push {rom_sel}",
        "push {rm_from_dll}",
        "retf",
        "1:",
        // DPMI entry completed in Ring 3: pop private bridge frame & switch to PM!
        "mov ebp, dword ptr [esp + 12]",
        "lea eax, [ebp + 54]",
        "mov word ptr [{vm86_sp}], ax",
        "lea ecx, [esp + 16]",
        "mov dword ptr [{dll_sp}], ecx",
        "movzx eax, word ptr [ebp + 44]",  // ret_ip
        "movzx ecx, word ptr [ebp + 42]",  // real_sp
        "mov dx, word ptr [ebp + 40]",     // CLIENT_SS_SEL (0x9F)
        "mov ss, dx",
        "mov esp, ecx",
        "push 0x87",                       // CLIENT_CS_SEL (LDT[16])
        "push eax",                        // ret_ip
        "mov edi, dword ptr ds:[ebp + 8]",
        "mov esi, dword ptr ds:[ebp + 12]",
        "mov ebx, dword ptr ds:[ebp + 24]",
        "mov edx, dword ptr ds:[ebp + 28]",
        "mov ecx, dword ptr ds:[ebp + 32]",
        "mov eax, dword ptr ds:[ebp + 36]",
        "mov ebp, dword ptr ds:[ebp + 16]",
        "push eax",
        "mov ax, 0x97",                    // PSP_SEL (LDT[18])
        "mov es, ax",
        "xor ax, ax",
        "mov fs, ax",
        "mov gs, ax",
        "mov ax, 0x8F",                    // CLIENT_DS_SEL (LDT[17])
        "mov ds, ax",
        "pop eax",
        "clc",
        "retf",
        dll_sp = sym crate::irq::DOS_DATA,
        dispatch = sym dos_vm86_dispatch,
        vm86_sp = const dos_abi::LOWMEM_VM86_SP_ADDR,
        low_mem_sel = const LOW_MEM_SEL,
        toggle_top = const DPMI_TOGGLE_STACK_TOP,
        rom_sel = const ROM_SEL,
        rm_from_dll = const ROM_FROM_DLL_16_OFF,
    );
}

#[repr(C)]
struct CbLaunch {
    pm_eip: u32,
    pm_cs: u32,
    host_ss: u32,
    host_esp: u32,
    rm_ss_sp_lin: u32,
    rm_struct_off: u32,
    rm_struct_sel: u32,
    use32: u32,
}

#[unsafe(no_mangle)]
extern "C" fn dos_cb_prepare(rm_ss: u32, rm_sp: u32, out: &mut CbLaunch) {
    let base = ((rm_ss & 0xFFFF) << 4).wrapping_add(rm_sp & 0xFFFF);
    let gs = unsafe { flat_read_u16(base) };
    let fs = unsafe { flat_read_u16(base + 2) };
    let es = unsafe { flat_read_u16(base + 4) };
    let ds = unsafe { flat_read_u16(base + 6) };
    let edi = unsafe { flat_read_u32(base + 8) };
    let esi = unsafe { flat_read_u32(base + 12) };
    let ebp = unsafe { flat_read_u32(base + 16) };
    let ebx = unsafe { flat_read_u32(base + 24) };
    let edx = unsafe { flat_read_u32(base + 28) };
    let ecx = unsafe { flat_read_u32(base + 32) };
    let eax = unsafe { flat_read_u32(base + 36) };
    let cb_idx = (unsafe { flat_read_u32(base + 40) } as usize).min(MAX_CALLBACKS - 1);
    let rm_flags = unsafe { flat_read_u16(base + 44) };
    let orig_sp = (rm_sp as u16).wrapping_add(46);

    let slot = (dos_data().cb_table.as_ptr() as u32) + (cb_idx as u32) * 16;
    let pm_eip = unsafe { flat_read_u32(slot) };
    let rm_struct_off = unsafe { flat_read_u32(slot + 4) };
    let pm_cs = unsafe { flat_read_u16(slot + 8) };
    let rm_struct_sel = unsafe { flat_read_u16(slot + 10) };

    // Build 50-byte DPMI RmCallStruct and write to ES:(E)DI.
    let mut rmcs = [0u8; 50];
    rmcs[0..4].copy_from_slice(&edi.to_le_bytes());
    rmcs[4..8].copy_from_slice(&esi.to_le_bytes());
    rmcs[8..12].copy_from_slice(&ebp.to_le_bytes());
    rmcs[16..20].copy_from_slice(&ebx.to_le_bytes());
    rmcs[20..24].copy_from_slice(&edx.to_le_bytes());
    rmcs[24..28].copy_from_slice(&ecx.to_le_bytes());
    rmcs[28..32].copy_from_slice(&eax.to_le_bytes());
    rmcs[32..34].copy_from_slice(&rm_flags.to_le_bytes());
    rmcs[34..36].copy_from_slice(&es.to_le_bytes());
    rmcs[36..38].copy_from_slice(&ds.to_le_bytes());
    rmcs[38..40].copy_from_slice(&fs.to_le_bytes());
    rmcs[40..42].copy_from_slice(&gs.to_le_bytes());
    rmcs[46..48].copy_from_slice(&orig_sp.to_le_bytes());
    rmcs[48..50].copy_from_slice(&(rm_ss as u16).to_le_bytes());
    unsafe { copy_flat_to_sel(rmcs.as_ptr() as u32, rm_struct_sel, rm_struct_off, 50) };

    let depth = unsafe { core::ptr::read(core::ptr::addr_of!(CB_DEPTH)) }.min(7);
    unsafe {
        (*core::ptr::addr_of_mut!(CB_STACK))[depth as usize] = (rm_struct_off, rm_struct_sel);
        core::ptr::write(core::ptr::addr_of_mut!(CB_DEPTH), depth + 1);
    }

    let use32 = unsafe { flat_read_u8(DPMI_CLIENT_USE32) } != 0;
    out.pm_eip = pm_eip;
    out.pm_cs = pm_cs as u32;
    out.host_ss = if use32 { HOST_STACK_PM32_SEL } else { HOST_STACK_PM16_SEL } as u32;
    out.host_esp = 0x1000u32.saturating_sub(depth * 512);
    out.rm_ss_sp_lin = ((rm_ss & 0xFFFF) << 4).wrapping_add(orig_sp as u32);
    out.rm_struct_off = rm_struct_off;
    out.rm_struct_sel = rm_struct_sel as u32;
    out.use32 = u32::from(use32);
}

#[unsafe(no_mangle)]
extern "C" fn dos_cb_finish() -> u32 {
    let depth = unsafe { core::ptr::read(core::ptr::addr_of!(CB_DEPTH)) }.saturating_sub(1);
    unsafe { core::ptr::write(core::ptr::addr_of_mut!(CB_DEPTH), depth) };
    let (rm_struct_off, rm_struct_sel) = unsafe { (*core::ptr::addr_of!(CB_STACK))[depth as usize] };

    // Place the 50-byte updated RmCallStruct below the current `dpmi_rm_sp`
    // in LowMem's `rm_stack` (always < 64 KiB, reachable with DS=0 in VM86).
    let rm_sp = unsafe { flat_read_u16(DPMI_RM_SP) } as u32;
    let dst = rm_sp.saturating_sub(64);
    unsafe { copy_sel_to_flat(rm_struct_sel, rm_struct_off, dst, 50) };
    dst
}

#[unsafe(naked)]
#[unsafe(no_mangle)]
unsafe extern "C" fn dos_cb_entry_32() {
    naked_asm!(
        "movzx edx, dx",
        "movzx ebx, bx",
        "mov eax, dword ptr [{dll_sp}]",
        "sub eax, 48",
        "mov dword ptr [{dll_sp}], eax",
        "mov esp, eax",
        "cld",
        "lea ecx, [esp + 16]",
        "push ecx",
        "push ebx",
        "push edx",
        "call {prepare}",
        "add esp, 12",
        "lea ebx, [esp + 16]",
        "mov ss, word ptr [ebx + 8]",
        "mov esp, dword ptr [ebx + 12]",
        "cmp dword ptr [ebx + 28], 0",
        "jz 1f",
        "push 0x0202",
        "push {user_int_sel}",
        "push {cb_ret_off}",
        "jmp 2f",
        "1:",
        ".byte 0x66, 0x68",
        ".word 0x0202",
        ".byte 0x66, 0x68",
        ".word {user_int_sel}",
        ".byte 0x66, 0x68",
        ".word {cb_ret_off}",
        "2:",
        "push dword ptr [ebx + 4]",
        "push dword ptr [ebx + 0]",
        "mov esi, dword ptr [ebx + 16]",
        "mov edi, dword ptr [ebx + 20]",
        "mov ax, word ptr [ebx + 24]",
        "mov es, ax",
        "lea eax, [ebx + 32]",
        "mov dword ptr [{dll_sp}], eax",
        "mov ax, {low_mem_sel}",
        "mov ds, ax",
        "xor eax, eax",
        "mov fs, ax",
        "mov gs, ax",
        "xor ebp, ebp",
        "retf",
        dll_sp = sym crate::irq::DOS_DATA,
        prepare = sym dos_cb_prepare,
        user_int_sel = const USER_INT_SEL,
        cb_ret_off = const DLL_CB_RET_OFF,
        low_mem_sel = const LOW_MEM_SEL,
    );
}

#[unsafe(naked)]
#[unsafe(no_mangle)]
unsafe extern "C" fn dos_cb_ret_32() {
    naked_asm!(
        "mov ax, {user_ds}",
        "mov ds, ax",
        "mov es, ax",
        "mov fs, ax",
        "mov gs, ax",
        "mov ss, ax",
        "mov esp, dword ptr [{dll_sp}]",
        "cld",
        "call {finish}",
        "mov ebp, eax",
        "mov ax, {low_mem_sel}",
        "mov ds, ax",
        "mov es, ax",
        "mov ss, ax",
        "mov esp, {toggle_top}",
        "push {rom_sel}",
        "push {rm_cb_ret}",
        "retf",
        user_ds = const USER_DS,
        dll_sp = sym crate::irq::DOS_DATA,
        finish = sym dos_cb_finish,
        low_mem_sel = const LOW_MEM_SEL,
        toggle_top = const DPMI_TOGGLE_STACK_TOP,
        rom_sel = const ROM_SEL,
        rm_cb_ret = const ROM_CB_RET_16_OFF,
    );
}

/// Build the 88-byte DPMI 0.9 + 1.0 exception frame on the host exception stack
/// (`host_ss : (host_esp - 88)`), plus the 8-byte `[handler_off, handler_sel]`
/// launch frame right below it at `host_esp - 96` so `dos_exc_entry_32` can
/// `retf` straight into the client's exception handler with `SS:ESP` pointing
/// at `RetF32`/`RetF16` and all GPRs preserved.
#[unsafe(no_mangle)]
extern "C" fn dos_exc_build_frame() {
    let ctx = exc_ctx_addr();
    let handler_off = unsafe { flat_read_u32(ctx + 0x00) };
    let handler_sel = unsafe { flat_read_u32(ctx + 0x04) };
    let err_code = unsafe { flat_read_u32(ctx + 0x08) };
    let f_eip = unsafe { flat_read_u32(ctx + 0x0C) };
    let f_cs = unsafe { flat_read_u32(ctx + 0x10) };
    let f_eflags = unsafe { flat_read_u32(ctx + 0x14) };
    let f_esp = unsafe { flat_read_u32(ctx + 0x18) };
    let f_ss = unsafe { flat_read_u32(ctx + 0x1C) };
    let f_ds = unsafe { flat_read_u32(ctx + 0x20) };
    let f_es = unsafe { flat_read_u32(ctx + 0x24) };
    let f_fs = unsafe { flat_read_u32(ctx + 0x28) };
    let f_gs = unsafe { flat_read_u32(ctx + 0x2C) };
    let from_vm86 = unsafe { flat_read_u32(ctx + 0x30) } != 0;
    let host_ss = unsafe { flat_read_u32(ctx + 0x34) } as u16;
    let host_esp = unsafe { flat_read_u32(ctx + 0x38) };
    let use32 = unsafe { flat_read_u8(DPMI_CLIENT_USE32) } != 0;

    let sel_stub = USER_INT_SEL as u32;
    let ret_v09 = DLL_EXC_RET_V09_OFF as u32;
    let ret_v10 = DLL_EXC_RET_V10_OFF as u32;

    // 96-byte buffer: [0..8] = launch [handler_off, handler_sel],
    //                 [8..40] = DPMI 0.9 RetF + ExcFrame32/16 (32 B),
    //                 [40..96] = DPMI 1.0 ExcFrameV10 (56 B).
    let mut buf = [0u8; 96];
    let put32 = |b: &mut [u8], off: usize, v: u32| {
        b[off..off + 4].copy_from_slice(&v.to_le_bytes());
    };
    let put16 = |b: &mut [u8], off: usize, v: u16| {
        b[off..off + 2].copy_from_slice(&v.to_le_bytes());
    };

    put32(&mut buf, 0, handler_off);
    put32(&mut buf, 4, handler_sel);

    if use32 {
        put32(&mut buf, 8 + 0x00, ret_v09);
        put32(&mut buf, 8 + 0x04, sel_stub);
        put32(&mut buf, 8 + 0x08, err_code);
        put32(&mut buf, 8 + 0x0C, f_eip);
        put32(&mut buf, 8 + 0x10, f_cs);
        put32(&mut buf, 8 + 0x14, f_eflags);
        put32(&mut buf, 8 + 0x18, f_esp);
        put32(&mut buf, 8 + 0x1C, f_ss);
    } else {
        put16(&mut buf, 8 + 0x00, ret_v09 as u16);
        put16(&mut buf, 8 + 0x02, sel_stub as u16);
        put16(&mut buf, 8 + 0x04, err_code as u16);
        put16(&mut buf, 8 + 0x06, f_eip as u16);
        put16(&mut buf, 8 + 0x08, f_cs as u16);
        put16(&mut buf, 8 + 0x0A, f_eflags as u16);
        put16(&mut buf, 8 + 0x0C, f_esp as u16);
        put16(&mut buf, 8 + 0x0E, f_ss as u16);
    }

    // DPMI 1.0 expanded frame at +0x20 from handler SS:ESP (offset 40 in buf).
    let (v10_ret_eip, v10_ret_cs) = if use32 {
        (ret_v10, sel_stub)
    } else {
        ((ret_v10 & 0xFFFF) | (sel_stub << 16), 0)
    };
    put32(&mut buf, 40 + 0x00, v10_ret_eip);
    put32(&mut buf, 40 + 0x04, v10_ret_cs);
    put32(&mut buf, 40 + 0x08, err_code);
    put32(&mut buf, 40 + 0x0C, f_eip);
    put32(&mut buf, 40 + 0x10, f_cs & 0xFFFF);
    put32(&mut buf, 40 + 0x14, f_eflags);
    put32(&mut buf, 40 + 0x18, f_esp);
    put32(&mut buf, 40 + 0x1C, f_ss & 0xFFFF);
    put32(&mut buf, 40 + 0x20, f_es & 0xFFFF);
    put32(&mut buf, 40 + 0x24, f_ds & 0xFFFF);
    put32(&mut buf, 40 + 0x28, f_fs & 0xFFFF);
    put32(&mut buf, 40 + 0x2C, f_gs & 0xFFFF);

    let launch_esp = host_esp.wrapping_sub(96);
    unsafe {
        copy_flat_to_sel(buf.as_ptr() as u32, host_ss, launch_esp, 96);
        // Far pointer for `lss esp, [ctx + 0x50]` = [launch_esp: u32, host_ss: u16].
        flat_write_u32(ctx + 0x50, launch_esp);
        flat_write_u16(ctx + 0x54, host_ss);
        // Handler segment registers (zeroed on VM86-origin faults per DPMI 0.9 §6.1.4).
        flat_write_u16(ctx + 0x56, if from_vm86 { 0 } else { f_ds as u16 });
        flat_write_u16(ctx + 0x58, if from_vm86 { 0 } else { f_es as u16 });
        flat_write_u16(ctx + 0x5A, if from_vm86 { 0 } else { f_fs as u16 });
        flat_write_u16(ctx + 0x5C, if from_vm86 { 0 } else { f_gs as u16 });
    }
}

/// Parse the handler-returned DPMI 0.9 or 1.0 exception frame from `live_ss:live_esp`
/// and store `(new_eip, new_cs, new_eflags, new_esp, new_ss)` into `DLL_EXC_CTX_ADDR`
/// for `SYS_SIGRETURN`.
#[unsafe(no_mangle)]
extern "C" fn dos_exc_parse_return(live_ss: u32, live_esp: u32) {
    let ctx = exc_ctx_addr();
    let via_v10 = unsafe { flat_read_u32(ctx + 0x3C) } != 0;
    let use32 = unsafe { flat_read_u8(DPMI_CLIENT_USE32) } != 0;
    let ss = (live_ss & 0xFFFF) as u16;
    let mut raw = [0u8; 56];
    let rd32 = |b: &[u8], off: usize| -> u32 {
        u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
    };
    let rd16 = |b: &[u8], off: usize| -> u32 {
        u16::from_le_bytes([b[off], b[off + 1]]) as u32
    };
    let (new_eip, new_cs, new_eflags, new_esp, new_ss) = if via_v10 {
        let popped = if use32 { 8 } else { 4 };
        let off = if use32 { live_esp } else { live_esp & 0xFFFF }.wrapping_sub(popped);
        unsafe { copy_sel_to_flat(ss, off, raw.as_mut_ptr() as u32, 56) };
        (
            rd32(&raw, 0x0C),
            rd32(&raw, 0x10) & 0xFFFF,
            rd32(&raw, 0x14),
            rd32(&raw, 0x18),
            rd32(&raw, 0x1C),
        )
    } else if use32 {
        unsafe { copy_sel_to_flat(ss, live_esp, raw.as_mut_ptr() as u32, 24) };
        (
            rd32(&raw, 0x04),
            rd32(&raw, 0x08),
            rd32(&raw, 0x0C),
            rd32(&raw, 0x10),
            rd32(&raw, 0x14),
        )
    } else {
        unsafe { copy_sel_to_flat(ss, live_esp & 0xFFFF, raw.as_mut_ptr() as u32, 12) };
        (
            rd16(&raw, 0x02),
            rd16(&raw, 0x04),
            rd16(&raw, 0x06),
            rd16(&raw, 0x08),
            rd16(&raw, 0x0A),
        )
    };
    unsafe {
        flat_write_u32(ctx + 0x0C, new_eip);
        flat_write_u32(ctx + 0x10, new_cs);
        flat_write_u32(ctx + 0x14, new_eflags);
        flat_write_u32(ctx + 0x18, new_esp);
        flat_write_u32(ctx + 0x1C, new_ss);
    }
}

#[unsafe(naked)]
#[unsafe(no_mangle)]
unsafe extern "C" fn dos_exc_entry_32() {
    naked_asm!(
        "pushad",
        "cld",
        "call {build}",
        "popad",
        "lss esp, fword ptr [{exc_ctx} + 0x50]",
        "mov es, word ptr [{exc_ctx} + 0x58]",
        "mov fs, word ptr [{exc_ctx} + 0x5A]",
        "mov gs, word ptr [{exc_ctx} + 0x5C]",
        "mov ds, word ptr [{exc_ctx} + 0x56]",
        "retf",
        build = sym dos_exc_build_frame,
        exc_ctx = sym crate::irq::EXC_CTX_DATA,
    );
}

#[unsafe(naked)]
#[unsafe(no_mangle)]
unsafe extern "C" fn dos_exc_ret_v09_32() {
    naked_asm!(
        "push eax",
        "push ds",
        "mov ax, {user_ds}",
        "mov ds, ax",
        "mov dword ptr [{exc_ctx} + 0x3C], 0",
        "jmp {common}",
        user_ds = const USER_DS,
        exc_ctx = sym crate::irq::EXC_CTX_DATA,
        common = sym dos_exc_ret_common,
    );
}

#[unsafe(naked)]
#[unsafe(no_mangle)]
unsafe extern "C" fn dos_exc_ret_v10_32() {
    naked_asm!(
        "push eax",
        "push ds",
        "mov ax, {user_ds}",
        "mov ds, ax",
        "mov dword ptr [{exc_ctx} + 0x3C], 1",
        "jmp {common}",
        user_ds = const USER_DS,
        exc_ctx = sym crate::irq::EXC_CTX_DATA,
        common = sym dos_exc_ret_common,
    );
}

#[unsafe(naked)]
#[unsafe(no_mangle)]
unsafe extern "C" fn dos_exc_ret_common() {
    naked_asm!(
        "pop ax",
        "mov word ptr [{exc_ctx} + 0x40], ax",
        "pop eax",
        "mov dword ptr [{exc_ctx} + 0x44], eax",
        "mov word ptr [{exc_ctx} + 0x48], es",
        "mov word ptr [{exc_ctx} + 0x4A], gs",
        "mov dword ptr [{exc_ctx} + 0x4C], edx",
        "mov dword ptr [{exc_ctx} + 0x50], ecx",
        "mov dword ptr [{exc_ctx} + 0x54], ebx",
        "mov ax, ss",
        "movzx eax, ax",
        "mov edx, esp",
        "mov cx, {user_ds}",
        "mov es, cx",
        "mov gs, cx",
        "mov ss, cx",
        "mov esp, dword ptr [{dll_sp}]",
        "pushad",
        "cld",
        "push edx",
        "push eax",
        "call {parse}",
        "add esp, 8",
        "popad",
        "mov edx, dword ptr [{exc_ctx} + 0x4C]",
        "mov ecx, dword ptr [{exc_ctx} + 0x50]",
        "xor ebx, ebx",
        "mov eax, {sys_sigreturn}",
        "int3",
        user_ds = const USER_DS,
        exc_ctx = sym crate::irq::EXC_CTX_DATA,
        dll_sp = sym crate::irq::DOS_DATA,
        parse = sym dos_exc_parse_return,
        sys_sigreturn = const SYS_SIGRETURN,
    );
}

#[inline(always)]
fn is_rm_unhooked(vec: u8) -> bool {
    let ivt_seg = unsafe { flat_read_u16((vec as u32) * 4 + 2) };
    ivt_seg == ROM_SEG
}

#[inline(always)]
fn conventional_key(word: u16) -> u16 {
    let scan = (word >> 8) as u8;
    let ascii = (word & 0xFF) as u8;
    if scan == 0xE0 && ascii == 0x0D {
        0x1C0D
    } else if scan == 0xE0 && ascii == 0x2F {
        0x352F
    } else if ascii == 0xE0 && scan != 0 {
        word & 0xFF00
    } else {
        word
    }
}

#[inline(always)]
fn handle_bios_vec(vec: u8, eax: &mut u32, ecx: &mut u32, edx: &mut u32, flags: &mut u32) -> bool {
    if !is_rm_unhooked(vec) {
        return false;
    }
    match vec {
        0x11 => {
            let eq = unsafe { flat_read_u16(0x0410) };
            *eax = (*eax & !0xFFFF) | eq as u32;
            true
        }
        0x12 => {
            let kb = unsafe { flat_read_u16(0x0413) };
            *eax = (*eax & !0xFFFF) | kb as u32;
            true
        }
        0x16 => {
            let ah = ((*eax >> 8) & 0xFF) as u8;
            match ah {
                0x01 | 0x11 => {
                    let head = unsafe { flat_read_u16(BDA_KB_HEAD) };
                    let tail = unsafe { flat_read_u16(BDA_KB_TAIL) };
                    if head == tail {
                        *flags |= EFLAGS_ZF;
                    } else {
                        *flags &= !EFLAGS_ZF;
                        let key = unsafe { flat_read_u16(0x0400 + head as u32) };
                        let out = if ah == 0x01 { conventional_key(key) } else { key };
                        *eax = (*eax & !0xFFFF) | out as u32;
                    }
                    true
                }
                0x02 | 0x12 => {
                    let fl = unsafe { flat_read_u8(BDA_KB_FLAGS) };
                    *eax = (*eax & !0xFF) | fl as u32;
                    true
                }
                0x00 | 0x10 => {
                    let head = unsafe { flat_read_u16(BDA_KB_HEAD) };
                    let tail = unsafe { flat_read_u16(BDA_KB_TAIL) };
                    if head == tail {
                        return false;
                    }
                    let key = unsafe { flat_read_u16(0x0400 + head as u32) };
                    let mut next = head.wrapping_add(2);
                    if next >= BDA_KB_RING_END {
                        next = BDA_KB_RING_FIRST;
                    }
                    unsafe { flat_write_u16(BDA_KB_HEAD, next) };
                    let out = if ah == 0x00 { conventional_key(key) } else { key };
                    *eax = (*eax & !0xFFFF) | out as u32;
                    true
                }
                // Matches `bios::keyboard::int16`: all other AHs (e.g. BC.EXE's
                // 290k `AX=B000h` probes) are no-ops.
                _ => true,
            }
        }
        0x1A => {
            let ah = ((*eax >> 8) & 0xFF) as u8;
            match ah {
                0x00 => {
                    let ticks = unsafe { flat_read_u32(BDA_TICK_COUNT) };
                    *ecx = (*ecx & !0xFFFF) | (ticks >> 16);
                    *edx = (*edx & !0xFFFF) | (ticks & 0xFFFF);
                    *eax &= !0xFF;
                    true
                }
                0x01 => {
                    let ticks = ((*ecx & 0xFFFF) << 16) | (*edx & 0xFFFF);
                    unsafe { flat_write_u32(BDA_TICK_COUNT, ticks) };
                    true
                }
                _ => false,
            }
        }
        0x1C | 0x28 | 0x4B => true,
        _ => false,
    }
}

#[inline(always)]
fn dpmi_install_check(
    eax: &mut u32,
    ebx: &mut u32,
    ecx: &mut u32,
    edx: &mut u32,
    esi: &mut u32,
    edi: &mut u32,
    es: &mut u16,
) {
    *eax &= !0xFFFF;
    *ebx = (*ebx & !0xFFFF) | 0x0001;
    *ecx = (*ecx & !0xFF) | 0x03;
    *edx = (*edx & !0xFFFF) | 0x005A;
    *esi &= !0xFFFF;
    *es = ROM_SEG;
    *edi = (*edi & !0xFFFF) | ROM_VM86_DPMI_ENTER_OFF as u32;
}

/// Complete Ring-3 `INT 2Fh` multiplex handler (MSCDEX, DPMI, XMS) shared by
/// both VM86 and PM callers.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn handle_int2f(
    is_vm86: bool,
    use32: bool,
    eax: &mut u32,
    ebx: &mut u32,
    ecx: &mut u32,
    edx: &mut u32,
    esi: &mut u32,
    edi: &mut u32,
    es: &mut u16,
    flags: &mut u32,
) -> bool {
    let ax = (*eax & 0xFFFF) as u16;
    match ax {
        0x1500 => {
            *ebx = (*ebx & !0xFFFF) | 1;
            *ecx = (*ecx & !0xFFFF) | 3;
            *eax = (*eax & !0xFF) | 0xFF;
            *flags &= !EFLAGS_CF;
            true
        }
        0x1501 => {
            let header = dos_data().cdrom_header;
            let far_ptr = ((header >> 4) << 16) | (header & 0xF);
            let mut rec = [0u8; 5];
            rec[0] = 0;
            rec[1..5].copy_from_slice(&far_ptr.to_le_bytes());
            if is_vm86 {
                let dst = (((*es) as u32) << 4).wrapping_add(*ebx & 0xFFFF);
                unsafe { core::ptr::copy_nonoverlapping(rec.as_ptr(), dst as *mut u8, 5) };
            } else {
                let off = if use32 { *ebx } else { *ebx & 0xFFFF };
                unsafe { copy_flat_to_sel(rec.as_ptr() as u32, *es, off, 5) };
            }
            *flags &= !EFLAGS_CF;
            true
        }
        0x150B => {
            *ebx = (*ebx & !0xFFFF) | 0xADAD;
            let supported = (*ecx & 0xFFFF) == 3;
            *eax = (*eax & !0xFFFF) | if supported { 0x5AD8 } else { 0 };
            *flags &= !EFLAGS_CF;
            true
        }
        0x150C => {
            *ebx = (*ebx & !0xFFFF) | 0x0200;
            *flags &= !EFLAGS_CF;
            true
        }
        0x150D => {
            let drive: u8 = 3;
            if is_vm86 {
                let dst = (((*es) as u32) << 4).wrapping_add(*ebx & 0xFFFF);
                unsafe { flat_write_u8(dst, drive) };
            } else {
                let off = if use32 { *ebx } else { *ebx & 0xFFFF };
                unsafe { copy_flat_to_sel(&drive as *const u8 as u32, *es, off, 1) };
            }
            *flags &= !EFLAGS_CF;
            true
        }
        0x1687 => {
            dpmi_install_check(eax, ebx, ecx, edx, esi, edi, es);
            true
        }
        0x168A => {
            *eax = (*eax & !0xFF) | 0x80;
            true
        }
        0x4300 => {
            *eax = (*eax & !0xFF) | 0x80;
            true
        }
        0x4310 => {
            *es = ROM_SEG;
            *ebx = (*ebx & !0xFFFF) | ROM_VM86_XMS_OFF as u32;
            true
        }
        0x7A00 => {
            ipx::discover(eax, edi, es);
            true
        }
        _ => true,
    }
}

pub(crate) const SYS_EXIT: u32 = 1;
pub(crate) const SYS_FORK: u32 = 2;
pub(crate) const SYS_READ: u32 = 3;
pub(crate) const SYS_WRITE: u32 = 4;
pub(crate) const SYS_OPEN: u32 = 5;
pub(crate) const SYS_CLOSE: u32 = 6;
pub(crate) const SYS_WAITPID: u32 = 7;
pub(crate) const SYS_UNLINK: u32 = 10;
pub(crate) const SYS_EXECVE: u32 = 11;
pub(crate) const SYS_CHMOD: u32 = 15;
pub(crate) const SYS_LSEEK: u32 = 19;
pub(crate) const SYS_RENAME: u32 = 38;
pub(crate) const SYS_MKDIR: u32 = 39;
pub(crate) const SYS_RMDIR: u32 = 40;
const SYS_DUP: u32 = 41;
const SYS_FCNTL: u32 = 55;
const SYS_DUP2: u32 = 63;
pub(crate) const SYS_MMAP: u32 = 90;
pub(crate) const SYS_MUNMAP: u32 = 91;
pub(crate) const SYS_STATFS: u32 = 99;
pub(crate) const SYS_KLOG: u32 = 103;
pub(crate) const SYS_STAT: u32 = 106;
pub(crate) const SYS_FSTAT: u32 = 108;
pub(crate) const SYS_SYSINFO: u32 = 116;
const SYS_FSYNC: u32 = 118;
pub(crate) const SYS_SIGRETURN: u32 = 119;
pub(crate) const SYS_MODIFY_LDT: u32 = 123;
pub(crate) const SYS_MPROTECT: u32 = 125;
pub(crate) const SYS_GETDENTS: u32 = 141;
pub(crate) const SYS_MREMAP: u32 = 163;
pub(crate) const SYS_MMAP_PHYS: u32 = 192;
pub(crate) const SYS_CLOCK_GETTIME: u32 = 265;
pub(crate) const SYS_FUTIMENS: u32 = 320;

pub(crate) const NULL_FILE_HANDLE: u32 = 99;
pub(crate) const EMS_DEVICE_HANDLE: u32 = 0xFE;
const MAX_DOS_FDS: u32 = 128;

/// Unmap a fast-file slot in Ring 3 via `SYS_MUNMAP` (syncing dirty pos if `sync_pos`).
pub(crate) fn unmap_all_fast_files() {
    for h in 3..dos_abi::FAST_FILE_MAX {
        unmap_fast_file_slot(h, true);
    }
}

fn unmap_fast_file_slot(h: u32, sync_pos: bool) {
    if h < 3 || h >= FAST_FILE_MAX {
        return;
    }
    let slot = (dos_data().fast_file_table.as_mut_ptr() as u32) + h * 16;
    let f = unsafe { flat_read_u32(slot + 12) };
    if f & 1 == 0 {
        return;
    }
    if sync_pos && (f & 2 != 0) {
        let pos = unsafe { flat_read_u32(slot + 8) };
        let _ = os_syscall3(SYS_LSEEK, h, pos, 0);
    }
    let base_va = unsafe { flat_read_u32(slot) };
    let size = unsafe { flat_read_u32(slot + 4) };
    if base_va != 0 && size != 0 {
        let _ = os_syscall3(SYS_MUNMAP, base_va, size, 0);
    }
    unsafe {
        flat_write_u32(slot, 0);
        flat_write_u32(slot + 4, 0);
        flat_write_u32(slot + 8, 0);
        flat_write_u32(slot + 12, 0);
    }
}

#[inline]
pub(crate) fn psp_set_jft(idx: u32, val: u8) -> bool {
    let psp_seg = dos_data().current_psp as u32;
    let base = psp_seg << 4;
    let max_files = unsafe { flat_read_u16(base + 0x32) } as u32;
    if idx >= max_files {
        return false;
    }
    let off = unsafe { flat_read_u16(base + 0x34) } as u32;
    let seg = unsafe { flat_read_u16(base + 0x36) } as u32;
    let jft_addr = (seg << 4) + off;
    unsafe { flat_write_u8(jft_addr + idx, val) };
    true
}

#[inline]
fn sft_clear_entry(handle: u32) {
    let lol = dos_data().lol;
    let sft_off = unsafe { flat_read_u16(lol + 4) } as u32;
    let sft_seg = unsafe { flat_read_u16(lol + 6) } as u32;
    let sft_addr = (sft_seg << 4) + sft_off;
    let count = unsafe { flat_read_u16(sft_addr + 4) } as u32;
    if handle < count {
        // SFT header is 6 bytes; each SftEntry is 59 bytes, refcount at +0.
        unsafe { flat_write_u16(sft_addr + 6 + handle * 59, 0) };
    }
}

fn bda_time_of_day() -> (u8, u8, u8, u8) {
    let ticks = unsafe { flat_read_u32(BDA_TICK_COUNT) } as u64;
    let total_centis = ticks.saturating_mul(65_536).saturating_mul(100) / 1_193_182;
    let total_secs = total_centis / 100;
    (
        ((total_secs / 3600) % 24) as u8,
        ((total_secs / 60) % 60) as u8,
        (total_secs % 60) as u8,
        (total_centis % 100) as u8,
    )
}

pub(crate) use dos_abi::{
    dos_datetime_to_local_unix, local_unix_to_dos_datetime, unix_to_dos_date,
};

/// Raw 3-argument `int3` syscall (no IPC marshaling).
#[inline(always)]
fn raw_os_syscall3(nr: u32, a1: u32, a2: u32, a3: u32) -> i32 {
    let ret: i32;
    unsafe {
        asm!(
            "push ebx",
            "mov ebx, {a1:e}",
            "int3",
            "pop ebx",
            inout("eax") nr => ret,
            a1 = in(reg) a1,
            in("ecx") a2,
            in("edx") a3,
            options(preserves_flags),
        );
    }
    ret
}

/// Raw 5-argument `int3` syscall (no IPC marshaling).
#[inline(always)]
fn raw_os_syscall5(nr: u32, a1: u32, a2: u32, a3: u32, a4: u32, a5: u32) -> i32 {
    let triple = [nr, a1, a4];
    let ret: i32;
    unsafe {
        asm!(
            "push ebx",
            "push esi",
            "mov ebx, dword ptr [eax + 4]",
            "mov esi, dword ptr [eax + 8]",
            "mov eax, dword ptr [eax]",
            "int3",
            "pop esi",
            "pop ebx",
            inout("eax") triple.as_ptr() => ret,
            in("ecx") a2,
            in("edx") a3,
            in("edi") a5,
            options(preserves_flags),
        );
    }
    ret
}

#[inline(never)]
fn ipc_os_syscall(nr: u32, a1: u32, a2: u32, a3: u32, a4: u32, a5: u32) -> i32 {
    const IPC_CAP: usize = arch_abi::PAGE_SIZE;
    let ipc = arch_abi::landing::IPC_VA as usize as *mut u8;
    match nr {
        SYS_READ => {
            if a3 == 0 {
                return raw_os_syscall3(SYS_READ, a1, 0, 0);
            }
            let mut rem = a3 as usize;
            let mut total = 0usize;
            while rem > 0 {
                let chunk = rem.min(IPC_CAP);
                let n = raw_os_syscall3(SYS_READ, a1, 0, chunk as u32);
                if n < 0 {
                    return if total == 0 { n } else { total as i32 };
                }
                if n == 0 {
                    break;
                }
                let got = (n as usize).min(chunk);
                unsafe {
                    core::ptr::copy_nonoverlapping(ipc, (a2 as usize + total) as *mut u8, got);
                }
                total += got;
                rem -= got;
                if got < chunk {
                    break;
                }
            }
            total as i32
        }
        SYS_WRITE => {
            if a3 == 0 {
                return raw_os_syscall3(SYS_WRITE, a1, 0, 0);
            }
            let mut rem = a3 as usize;
            let mut total = 0usize;
            while rem > 0 {
                let chunk = rem.min(IPC_CAP);
                unsafe {
                    core::ptr::copy_nonoverlapping((a2 as usize + total) as *const u8, ipc, chunk);
                }
                let n = raw_os_syscall3(SYS_WRITE, a1, 0, chunk as u32);
                if n < 0 {
                    return if total == 0 { n } else { total as i32 };
                }
                if n == 0 {
                    break;
                }
                let put = (n as usize).min(chunk);
                if unsafe { core::ptr::read_volatile(ipc) } == 1 {
                    let base = a2 as usize + total;
                    for i in 0..put {
                        let b = unsafe { *((base + i) as *const u8) };
                        let _ = video::teletype_emulated(b, 0x07);
                    }
                }
                total += put;
                rem -= put;
                if put < chunk {
                    break;
                }
            }
            total as i32
        }
        SYS_OPEN | SYS_UNLINK | SYS_MKDIR | SYS_RMDIR | SYS_CHMOD => {
            let len = a2 as usize;
            if len > IPC_CAP {
                return -36; // ENAMETOOLONG
            }
            if len > 0 {
                unsafe { core::ptr::copy_nonoverlapping(a1 as usize as *const u8, ipc, len); }
            }
            raw_os_syscall5(nr, 0, a2, a3, a4, a5)
        }
        SYS_RENAME => {
            let old_len = a2 as usize;
            let new_len = a4 as usize;
            if old_len.saturating_add(new_len) > IPC_CAP {
                return -36; // ENAMETOOLONG
            }
            unsafe {
                if old_len > 0 {
                    core::ptr::copy_nonoverlapping(a1 as usize as *const u8, ipc, old_len);
                }
                if new_len > 0 {
                    core::ptr::copy_nonoverlapping(a3 as usize as *const u8, ipc.add(old_len), new_len);
                }
            }
            raw_os_syscall5(SYS_RENAME, 0, a2, a2, a4, 0)
        }
        SYS_STAT | SYS_STATFS => {
            let len = a2 as usize;
            if len > IPC_CAP {
                return -36;
            }
            if len > 0 {
                unsafe { core::ptr::copy_nonoverlapping(a1 as usize as *const u8, ipc, len); }
            }
            let rc = raw_os_syscall3(nr, 0, a2, 0);
            if rc == 0 {
                unsafe { core::ptr::copy_nonoverlapping(ipc, a3 as usize as *mut u8, 16); }
            }
            rc
        }
        dos_abi::SYS_LOOKUP_CASE => {
            let len = a2 as usize;
            if len > IPC_CAP {
                return -36;
            }
            if len > 0 {
                unsafe { core::ptr::copy_nonoverlapping(a1 as usize as *const u8, ipc, len); }
            }
            let cap = (a4 as usize).min(IPC_CAP);
            let rc = raw_os_syscall5(nr, 0, a2, 0, cap as u32, 0);
            if rc > 0 {
                let got = (rc as usize).min(cap);
                unsafe { core::ptr::copy_nonoverlapping(ipc, a3 as usize as *mut u8, got); }
            }
            rc
        }
        SYS_GETDENTS => {
            let len = a2 as usize;
            if len > IPC_CAP {
                return -36;
            }
            if len > 0 {
                unsafe { core::ptr::copy_nonoverlapping(a1 as usize as *const u8, ipc, len); }
            }
            let cap = (a5 as usize).min(IPC_CAP);
            let rc = raw_os_syscall5(SYS_GETDENTS, 0, a2, a3, 0, cap as u32);
            if rc > 0 {
                let got = (rc as usize).min(cap);
                unsafe { core::ptr::copy_nonoverlapping(ipc, a4 as usize as *mut u8, got); }
            }
            rc
        }
        SYS_FSTAT => {
            let rc = raw_os_syscall3(SYS_FSTAT, a1, 0, a3);
            if rc == 0 {
                let bytes = if a3 == 1 { 24 } else { 12 };
                unsafe { core::ptr::copy_nonoverlapping(ipc, a2 as usize as *mut u8, bytes); }
            }
            rc
        }
        SYS_MODIFY_LDT => match a1 {
            0 => {
                let rc = raw_os_syscall3(SYS_MODIFY_LDT, 0, a2, 0);
                if rc >= 0 {
                    unsafe { core::ptr::copy_nonoverlapping(ipc, a3 as usize as *mut u8, 8); }
                }
                rc
            }
            1 | 2 => {
                unsafe { core::ptr::copy_nonoverlapping(a3 as usize as *const u8, ipc, 8); }
                raw_os_syscall3(SYS_MODIFY_LDT, a1, a2, 0)
            }
            _ => raw_os_syscall5(nr, a1, a2, a3, a4, a5),
        },
        SYS_FCNTL => {
            if a2 == 6 {
                unsafe { core::ptr::copy_nonoverlapping(a3 as usize as *const u8, ipc, 12); }
                raw_os_syscall3(SYS_FCNTL, a1, a2, 0)
            } else {
                raw_os_syscall3(SYS_FCNTL, a1, a2, a3)
            }
        }
        SYS_CLOCK_GETTIME => {
            let rc = raw_os_syscall3(SYS_CLOCK_GETTIME, a1, 0, 0);
            if rc == 0 {
                unsafe { core::ptr::copy_nonoverlapping(ipc, a2 as usize as *mut u8, 8); }
            }
            rc
        }
        SYS_SIGRETURN => {
            match a1 {
                2 | 5 | 6 | 8 => unsafe {
                    let src = (&raw const crate::irq::USER_PF_CTX_DATA).cast::<u8>();
                    core::ptr::copy_nonoverlapping(src, ipc, core::mem::size_of::<arch_abi::Regs>());
                },
                4 => unsafe {
                    let src = (&raw const crate::irq::IRQ_CTX_DATA).cast::<u8>();
                    core::ptr::copy_nonoverlapping(src, ipc, core::mem::size_of::<arch_abi::Regs>());
                },
                _ => {}
            }
            raw_os_syscall5(nr, a1, a2, a3, a4, a5)
        }
        _ => raw_os_syscall5(nr, a1, a2, a3, a4, a5),
    }
}

/// Invoke the RetroOS kernel's generic OS syscall (`int3` from flat `USER_CS`).
#[inline(always)]
pub(crate) fn os_syscall3(nr: u32, a1: u32, a2: u32, a3: u32) -> i32 {
    ipc_os_syscall(nr, a1, a2, a3, 0, 0)
}

/// 5-argument OS syscall (`int3` from flat `USER_CS`).
#[inline(always)]
pub(crate) fn os_syscall5(nr: u32, a1: u32, a2: u32, a3: u32, a4: u32, a5: u32) -> i32 {
    ipc_os_syscall(nr, a1, a2, a3, a4, a5)
}

#[inline(always)]
pub(crate) fn errno_to_dos(err: i32) -> u16 {
    match -err {
        2 => 2,      // ENOENT -> file not found
        3 => 3,      // path not found
        9 => 6,      // EBADF -> invalid handle
        13 => 5,     // EACCES -> access denied
        15 => 15,    // invalid drive
        17 => 5,     // EEXIST -> access denied (AH=5Bh maps -17 -> 80 explicitly)
        18 => 17,    // EXDEV -> not same device
        22 => 1,     // EINVAL -> invalid function
        24 => 4,     // EMFILE -> too many open files
        28 => 39,    // ENOSPC -> insufficient disk space
        30 => 5,     // EROFS -> access denied
        33 => 33,    // lock violation
        38 => 1,     // ENOSYS -> invalid function
        39 => 5,     // ENOTEMPTY -> access denied
        _ => 1,
    }
}

#[inline(always)]
fn read_guest_u8(is_vm86: bool, seg: u16, off: u32) -> u8 {
    if is_vm86 {
        unsafe { flat_read_u8(((seg as u32) << 4).wrapping_add(off & 0xFFFF)) }
    } else {
        unsafe { sel_read_u8(seg, off) }
    }
}

#[inline(always)]
fn write_guest_u8(is_vm86: bool, seg: u16, off: u32, val: u8) {
    if is_vm86 {
        unsafe { flat_write_u8(((seg as u32) << 4).wrapping_add(off & 0xFFFF), val) }
    } else {
        unsafe { sel_write_u8(seg, off, val) }
    }
}

#[inline(always)]
fn parse_fcb_ring3(
    is_vm86: bool,
    use32: bool,
    eax: &mut u32,
    esi: &mut u32,
    edi: u32,
    ds: u16,
    es: u16,
) {
    let mut si = (*esi & 0xFFFF) as u16;
    let fcb_off = if !is_vm86 && use32 { edi } else { edi & 0xFFFF };
    let flags = (*eax & 0xFF) as u8;
    if flags & 1 != 0 {
        loop {
            let ch = read_guest_u8(is_vm86, ds, si as u32);
            if ch == b' ' || ch == b'\t' || ch == b';' || ch == b',' {
                si = si.wrapping_add(1);
            } else {
                break;
            }
        }
    }
    let mut name = [b' '; 11];
    let ch0 = read_guest_u8(is_vm86, ds, si as u32);
    let ch1 = read_guest_u8(is_vm86, ds, si.wrapping_add(1) as u32);
    let drive = if ch1 == b':' && ch0.is_ascii_alphabetic() {
        si = si.wrapping_add(2);
        ch0.to_ascii_uppercase() - b'A' + 1
    } else {
        0
    };
    write_guest_u8(is_vm86, es, fcb_off, drive);
    let mut pos = 0usize;
    loop {
        let ch = read_guest_u8(is_vm86, ds, si as u32);
        if ch == b'.' || ch == 0 || ch == b' ' || ch == b'/' || ch == b'\\' || ch == b'\r' {
            break;
        }
        if ch == b'*' {
            while pos < 8 {
                name[pos] = b'?';
                pos += 1;
            }
            si = si.wrapping_add(1);
            break;
        }
        if pos < 8 {
            name[pos] = ch.to_ascii_uppercase();
            pos += 1;
        }
        si = si.wrapping_add(1);
    }
    if read_guest_u8(is_vm86, ds, si as u32) == b'.' {
        si = si.wrapping_add(1);
        pos = 0;
        loop {
            let ch = read_guest_u8(is_vm86, ds, si as u32);
            if ch == 0 || ch == b' ' || ch == b'/' || ch == b'\\' || ch == b'\r' {
                break;
            }
            if ch == b'*' {
                while pos < 3 {
                    name[8 + pos] = b'?';
                    pos += 1;
                }
                si = si.wrapping_add(1);
                break;
            }
            if pos < 3 {
                name[8 + pos] = ch.to_ascii_uppercase();
                pos += 1;
            }
            si = si.wrapping_add(1);
        }
    }
    let mut has_wild = false;
    for (i, &b) in name.iter().enumerate() {
        if b == b'?' {
            has_wild = true;
        }
        write_guest_u8(is_vm86, es, fcb_off.wrapping_add(1 + i as u32), b);
    }
    *esi = (*esi & !0xFFFF) | si as u32;
    *eax = (*eax & !0xFF) | u32::from(has_wild);
}

/// Ring-3 `INT 21h` handler shared by both VM86 and PM callers (`AH=3Fh`/`42h`
/// `mmap`-backed read-only files, `AH=0Dh`/`1Ah`/`2Fh`/`29h`/`30h`/`32h`/`2Eh`/`54h`/
/// `33h`/`34h`/`37h`/`52h`/`5Dh`/`25h`/`35h`, and `AX=FF87h`).
#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn handle_dos_int21(
    is_vm86: bool,
    use32: bool,
    eax: &mut u32,
    ebx: &mut u32,
    ecx: &mut u32,
    edx: &mut u32,
    esi: &mut u32,
    edi: &mut u32,
    ds: &mut u16,
    es: &mut u16,
    flags: &mut u32,
) -> bool {
    let ax = (*eax & 0xFFFF) as u16;
    if ax == 0xFF87 {
        dpmi_install_check(eax, ebx, ecx, edx, esi, edi, es);
        return true;
    }
    let ah = (ax >> 8) as u8;
    match ah {
        // AH=0Dh: Disk Reset — no-op on RAM/VFS.
        0x0D => true,
        // AH=1Ah: Set DTA address (DS:(E)DX) — handles VM86, flat, and LDT selectors.
        0x1A => {
            let dta = if is_vm86 {
                ((*ds as u32) << 4).wrapping_add(*edx & 0xFFFF)
            } else if *ds == LOW_MEM_SEL || *ds == USER_DS {
                if use32 { *edx } else { *edx & 0xFFFF }
            } else {
                let off = if use32 { *edx } else { *edx & 0xFFFF };
                let Some(desc) = ldt_read_sel(*ds) else {
                    return false;
                };
                desc_base(desc).wrapping_add(off)
            };
            dos_data().dta = dta;
            true
        }
        // AH=2Fh: Get DTA address -> ES:(E)BX.
        0x2F => {
            let dta = dos_data().dta;
            if dta == 0 {
                return false;
            }
            if is_vm86 {
                *es = (dta >> 4) as u16;
                *ebx = (*ebx & !0xFFFF) | (dta & 0x0F);
            } else {
                *es = LOW_MEM_SEL;
                *ebx = dta;
            }
            true
        }
        // AH=29h: Parse filename into FCB (DS:SI -> ES:DI).
        0x29 => {
            parse_fcb_ring3(is_vm86, use32, eax, esi, *edi, *ds, *es);
            true
        }
        // AH=32h: Get DPB -> AL=0xFF (not FAT DPB).
        0x32 => {
            *eax = (*eax & !0xFF) | 0xFF;
            *flags &= !EFLAGS_CF;
            true
        }
        // AH=37h: Get/Set switch character ('/').
        0x37 => match (*eax & 0xFF) as u8 {
            0x00 => {
                *eax &= !0xFF;
                *edx = (*edx & !0xFF) | b'/' as u32;
                *flags &= !EFLAGS_CF;
                true
            }
            0x01 => {
                *eax &= !0xFF;
                *flags &= !EFLAGS_CF;
                true
            }
            _ => {
                *eax = (*eax & !0xFF) | 0xFF;
                true
            }
        },
        // AH=48h: Allocate conventional memory block (BX=paragraphs) -> AX=seg.
        0x48 => {
            let lol = dos_data().lol;
            let first_mcb = unsafe { flat_read_u16(lol.wrapping_sub(2)) };
            if first_mcb == 0 || first_mcb >= dos_abi::mcb::CONV_MEM_TOP {
                return false;
            }
            let owner = dos_data().current_psp;
            let strategy = dos_data().alloc_strategy;
            let mut mem = FlatMcbMem;
            match dos_abi::mcb::alloc(&mut mem, first_mcb, owner, (*ebx & 0xFFFF) as u16, strategy) {
                Ok(seg) => {
                    *eax = (*eax & !0xFFFF) | seg as u32;
                    *flags &= !EFLAGS_CF;
                }
                Err(avail) => {
                    *ebx = (*ebx & !0xFFFF) | avail as u32;
                    *eax = (*eax & !0xFFFF) | 8;
                    *flags |= EFLAGS_CF;
                }
            }
            true
        }
        // AH=49h: Free conventional memory block (ES=segment).
        0x49 => {
            let lol = dos_data().lol;
            let first_mcb = unsafe { flat_read_u16(lol.wrapping_sub(2)) };
            if first_mcb == 0 || first_mcb >= dos_abi::mcb::CONV_MEM_TOP {
                return false;
            }
            let mut mem = FlatMcbMem;
            match dos_abi::mcb::free(&mut mem, first_mcb, *es) {
                Ok(()) => *flags &= !EFLAGS_CF,
                Err(err) => {
                    *eax = (*eax & !0xFFFF) | err as u32;
                    *flags |= EFLAGS_CF;
                }
            }
            true
        }
        // AH=4Ah: Resize conventional memory block (ES=segment, BX=new paras).
        0x4A => {
            let lol = dos_data().lol;
            let first_mcb = unsafe { flat_read_u16(lol.wrapping_sub(2)) };
            if first_mcb == 0 || first_mcb >= dos_abi::mcb::CONV_MEM_TOP {
                return false;
            }
            let mut mem = FlatMcbMem;
            match dos_abi::mcb::resize(&mut mem, first_mcb, *es, (*ebx & 0xFFFF) as u16) {
                Ok(()) => *flags &= !EFLAGS_CF,
                Err((err, max)) => {
                    *ebx = (*ebx & !0xFFFF) | max as u32;
                    *eax = (*eax & !0xFFFF) | err as u32;
                    *flags |= EFLAGS_CF;
                }
            }
            true
        }
        // AH=58h: Get/Set allocation strategy & UMB link state.
        0x58 => match (*eax & 0xFF) as u8 {
            0x00 => {
                let s = dos_data().alloc_strategy as u32;
                *eax = (*eax & !0xFFFF) | s;
                *flags &= !EFLAGS_CF;
                true
            }
            0x01 => {
                dos_data().alloc_strategy = (*ebx & 0xFFFF) as u16;
                *flags &= !EFLAGS_CF;
                true
            }
            0x02 => {
                let u = unsafe { core::ptr::read(core::ptr::addr_of!(UMB_LINK)) } as u32;
                *eax = (*eax & !0xFFFF) | u;
                *flags &= !EFLAGS_CF;
                true
            }
            0x03 => {
                unsafe { core::ptr::write(core::ptr::addr_of_mut!(UMB_LINK), (*ebx & 0xFFFF) as u16) };
                *flags &= !EFLAGS_CF;
                true
            }
            _ => {
                *eax = (*eax & !0xFFFF) | 1;
                *flags |= EFLAGS_CF;
                true
            }
        },
        // AH=52h: Get List of Lists -> ES:BX.
        0x52 => {
            let lol = dos_data().lol;
            if is_vm86 {
                *es = (lol >> 4) as u16;
                *ebx = (*ebx & !0xFFFF) | (lol & 0x0F);
            } else {
                *es = LOW_MEM_SEL;
                *ebx = lol;
            }
            *flags &= !EFLAGS_CF;
            true
        }
        // AH=5Dh AL=06h: Get Swappable Data Area -> DS:SI, CX=DX=256.
        0x5D => match (*eax & 0xFF) as u8 {
            0x06 => {
                let syspsp = dos_data().indos_flag.wrapping_sub(0xFE);
                if is_vm86 {
                    *ds = (syspsp >> 4) as u16;
                    *esi &= !0xFFFF;
                } else {
                    *ds = LOW_MEM_SEL;
                    *esi = syspsp;
                }
                *ecx = (*ecx & !0xFFFF) | 256;
                *edx = (*edx & !0xFFFF) | 256;
                *flags &= !EFLAGS_CF;
                true
            }
            _ => false,
        },
        // AH=2Ah: Get system date -> CX=year, DH=month, DL=day, AL=dow.
        0x2A => {
            let mut ts = [0u32; 2];
            if os_syscall3(SYS_CLOCK_GETTIME, 0, ts.as_mut_ptr() as u32, 0) == 0 {
                let (year, month, day, dow) = unix_to_dos_date(ts[0]);
                *ecx = (*ecx & !0xFFFF) | year as u32;
                *edx = (*edx & !0xFFFF) | ((month as u32) << 8) | day as u32;
                *eax = (*eax & !0xFF) | dow as u32;
                true
            } else {
                false
            }
        }
        // AH=2Bh: Set system date (CX=year, DH=month, DL=day) -> AL=0 ok / FF invalid.
        0x2B => {
            let year = (*ecx & 0xFFFF) as u16;
            let month = ((*edx >> 8) & 0xFF) as u8;
            let day = (*edx & 0xFF) as u8;
            let ok = (1980..=2099).contains(&year) && (1..=12).contains(&month) && (1..=31).contains(&day);
            *eax = (*eax & !0xFF) | if ok { 0 } else { 0xFF };
            true
        }
        // AH=2Ch: Get system time -> CH=hour, CL=min, DH=sec, DL=centis (0 traps in DOS!).
        0x2C => {
            let (hour, min, sec, centis) = if dos_data().win16_mode != 0 {
                let mut ts = [0u32; 2];
                let _ = os_syscall3(SYS_CLOCK_GETTIME, 0, ts.as_mut_ptr() as u32, 0);
                let day_secs = ts[0] % 86_400;
                (
                    (day_secs / 3600) % 24,
                    (day_secs / 60) % 60,
                    day_secs % 60,
                    (ts[1] / 10_000_000) % 100,
                )
            } else {
                let (h, m, s, c) = bda_time_of_day();
                (h as u32, m as u32, s as u32, c as u32)
            };
            *ecx = (*ecx & !0xFFFF) | (hour << 8) | min;
            *edx = (*edx & !0xFFFF) | (sec << 8) | centis;
            true
        }
        // AH=2Dh: Set system time (CH=hour, CL=min, DH=sec, DL=centis) -> AL=0 / FF.
        0x2D => {
            let hour = ((*ecx >> 8) & 0xFF) as u32;
            let min = (*ecx & 0xFF) as u32;
            let sec = ((*edx >> 8) & 0xFF) as u32;
            let centis = (*edx & 0xFF) as u32;
            if hour < 24 && min < 60 && sec < 60 && centis < 100 {
                let total_centis = ((hour * 3600 + min * 60 + sec) as u64) * 100 + centis as u64;
                let ticks = (total_centis * 1_193_182 / (65_536 * 100)) as u32;
                unsafe { flat_write_u32(BDA_TICK_COUNT, ticks) };
                *eax &= !0xFF;
            } else {
                *eax = (*eax & !0xFF) | 0xFF;
            }
            true
        }
        // AH=02h: Display character (DL) via `SYS_WRITE(1, ...)`.
        0x02 => {
            let b = (*edx & 0xFF) as u8;
            let _ = os_syscall3(SYS_WRITE, 1, &b as *const u8 as u32, 1);
            true
        }
        // AH=06h: Direct console I/O (DL=0xFF input via BDA ring, else output via `SYS_WRITE`).
        0x06 => {
            let dl = (*edx & 0xFF) as u8;
            if dl != 0xFF {
                let _ = os_syscall3(SYS_WRITE, 1, &dl as *const u8 as u32, 1);
                return true;
            }
            let pending = unsafe { flat_read_u8(dos_abi::DLL_PENDING_CHAR_ADDR) };
            if pending != 0 {
                unsafe { flat_write_u8(dos_abi::DLL_PENDING_CHAR_ADDR, 0) };
                *eax = (*eax & !0xFF) | pending as u32;
                *flags &= !EFLAGS_ZF;
                return true;
            }
            let head = unsafe { flat_read_u16(BDA_KB_HEAD) };
            let tail = unsafe { flat_read_u16(BDA_KB_TAIL) };
            if head == tail {
                *flags |= EFLAGS_ZF;
                return true;
            }
            let word = conventional_key(unsafe { flat_read_u16(0x0400u32 + head as u32) });
            let next = if head + 2 >= BDA_KB_RING_END { BDA_KB_RING_FIRST } else { head + 2 };
            unsafe { flat_write_u16(BDA_KB_HEAD, next) };
            let ascii = (word & 0xFF) as u8;
            let scan = (word >> 8) as u8;
            if ascii == 0 && scan != 0 {
                unsafe { flat_write_u8(dos_abi::DLL_PENDING_CHAR_ADDR, scan) };
            }
            *eax = (*eax & !0xFF) | ascii as u32;
            *flags &= !EFLAGS_ZF;
            true
        }
        // AH=09h: Display `$`-terminated string at DS:(E)DX via `SYS_WRITE(1, ...)`.
        0x09 => {
            let mut off = if is_vm86 {
                ((*ds as u32) << 4).wrapping_add(*edx & 0xFFFF)
            } else if use32 {
                *edx
            } else {
                *edx & 0xFFFF
            };
            let mut chunk = [0u8; 256];
            let mut total = 0u32;
            while total <= 0xFFFF {
                let mut n = 0usize;
                let mut done = false;
                while n < chunk.len() && total <= 0xFFFF {
                    let ch = if is_vm86 {
                        unsafe { flat_read_u8(off) }
                    } else {
                        unsafe { sel_read_u8(*ds, off) }
                    };
                    if ch == b'$' {
                        done = true;
                        break;
                    }
                    chunk[n] = ch;
                    n += 1;
                    off = off.wrapping_add(1);
                    total += 1;
                }
                if n > 0 {
                    let _ = os_syscall3(SYS_WRITE, 1, chunk.as_ptr() as u32, n as u32);
                }
                if done {
                    break;
                }
            }
            true
        }
        // AH=0Ch: Flush keyboard buffer then execute function in AL.
        0x0C => {
            let head = unsafe { flat_read_u16(BDA_KB_HEAD) };
            unsafe {
                flat_write_u16(BDA_KB_TAIL, head);
                flat_write_u8(dos_abi::DLL_PENDING_CHAR_ADDR, 0);
            }
            if (*eax & 0xFF) == 0x06 {
                let dl = (*edx & 0xFF) as u8;
                if dl == 0xFF {
                    *flags |= EFLAGS_ZF; // just flushed
                } else {
                    let _ = os_syscall3(SYS_WRITE, 1, &dl as *const u8 as u32, 1);
                }
            }
            true
        }
        // AH=FFh: Unimplemented / extender check -> CF=1.
        0xFF => {
            *flags |= EFLAGS_CF;
            true
        }
        // AH=0Bh: Check Standard Input Status (0 traps via BDA keyboard ring!).
        0x0B => {
            let pending = unsafe { flat_read_u8(dos_abi::DLL_PENDING_CHAR_ADDR) };
            let head = unsafe { flat_read_u16(BDA_KB_HEAD) };
            let tail = unsafe { flat_read_u16(BDA_KB_TAIL) };
            let al = if pending != 0 || head != tail { 0xFF } else { 0 };
            *eax = (*eax & !0xFF) | al;
            true
        }
        // AH=3Fh: Read from file (BX=handle, CX=count, DS:(E)DX=buffer).
        0x3F => {
            let h = *ebx & 0xFFFF;
            if h == NULL_FILE_HANDLE {
                *eax &= !0xFFFF;
                *flags &= !EFLAGS_CF;
                return true;
            }
            if h >= 3 && h < FAST_FILE_MAX {
                let slot = (dos_data().fast_file_table.as_mut_ptr() as u32) + h * 16;
                let f = unsafe { flat_read_u32(slot + 12) };
                if f & 1 != 0 {
                    let base_va = unsafe { flat_read_u32(slot) };
                    let size = unsafe { flat_read_u32(slot + 4) };
                    let pos = unsafe { flat_read_u32(slot + 8) };
                    let count = *ecx & 0xFFFF;
                    let avail = size.saturating_sub(pos);
                    let n = if count < avail { count } else { avail };
                    if n > 0 {
                        if is_vm86 {
                            let dst = ((*ds as u32) << 4).wrapping_add(*edx & 0xFFFF);
                            vif::invalidate_written_range(dst, n);
                            let src = unsafe {
                                core::slice::from_raw_parts((base_va + pos) as *const u8, n as usize)
                            };
                            write_dos_linear(dst, src);
                        } else {
                            let dst_off = if use32 { *edx } else { *edx & 0xFFFF };
                            if let Some(flat_dst) = sel_flat_range(*ds, dst_off, n) {
                                vif::invalidate_written_range(flat_dst, n);
                                if overlaps_trapped_vga(flat_dst, n) {
                                    let src = unsafe {
                                        core::slice::from_raw_parts((base_va + pos) as *const u8, n as usize)
                                    };
                                    write_dos_linear(flat_dst, src);
                                } else {
                                    unsafe { copy_flat_to_sel(base_va + pos, *ds, dst_off, n) };
                                }
                            } else {
                                unsafe { copy_flat_to_sel(base_va + pos, *ds, dst_off, n) };
                            }
                        }
                        unsafe {
                            flat_write_u32(slot + 8, pos + n);
                            flat_write_u32(slot + 12, f | 2);
                        }
                    }
                    *eax = (*eax & !0xFFFF) | n;
                    *flags &= !EFLAGS_CF;
                    return true;
                }
            }
            // Regular VFS file (non-fast-file): read via generic OS `INT 0x80` `SYS_READ`.
            let count = *ecx & 0xFFFF;
            if is_vm86 {
                let dst = ((*ds as u32) << 4).wrapping_add(*edx & 0xFFFF);
                if overlaps_trapped_vga(dst, count) {
                    let mut bounce = [0u8; 4096];
                    let mut rem = count;
                    let mut total = 0u32;
                    while rem > 0 {
                        let chunk = if rem < 4096 { rem } else { 4096 };
                        let rc = os_syscall3(SYS_READ, h, bounce.as_mut_ptr() as u32, chunk);
                        if rc == -19 && total == 0 {
                            *eax &= !0xFFFF;
                            *flags &= !EFLAGS_CF;
                            return true;
                        }
                        if rc < 0 {
                            if total == 0 {
                                *eax = (*eax & !0xFFFF) | errno_to_dos(rc) as u32;
                                *flags |= EFLAGS_CF;
                                return true;
                            }
                            break;
                        }
                        let got = rc as u32;
                        if got == 0 {
                            break;
                        }
                        write_dos_linear(dst.wrapping_add(total), &bounce[..got as usize]);
                        rem -= got;
                        total += got;
                        if got < chunk {
                            break;
                        }
                    }
                    *eax = (*eax & !0xFFFF) | (total & 0xFFFF);
                    *flags &= !EFLAGS_CF;
                    return true;
                }
                let rc = os_syscall3(SYS_READ, h, dst, count);
                if rc == -19 {
                    *eax &= !0xFFFF;
                    *flags &= !EFLAGS_CF;
                    return true;
                }
                if rc < 0 {
                    *eax = (*eax & !0xFFFF) | errno_to_dos(rc) as u32;
                    *flags |= EFLAGS_CF;
                } else {
                    if rc > 0 {
                        vif::invalidate_written_range(dst, rc as u32);
                    }
                    *eax = (*eax & !0xFFFF) | (rc as u32 & 0xFFFF);
                    *flags &= !EFLAGS_CF;
                }
                true
            } else {
                let mut dst_off = if use32 { *edx } else { *edx & 0xFFFF };
                if let Some(flat_dst) = sel_flat_range(*ds, dst_off, count)
                    && !overlaps_trapped_vga(flat_dst, count)
                {
                    let rc = os_syscall3(SYS_READ, h, flat_dst, count);
                    if rc == -19 {
                        *eax &= !0xFFFF;
                        *flags &= !EFLAGS_CF;
                        return true;
                    }
                    if rc < 0 {
                        *eax = (*eax & !0xFFFF) | errno_to_dos(rc) as u32;
                        *flags |= EFLAGS_CF;
                    } else {
                        if rc > 0 {
                            vif::invalidate_written_range(flat_dst, rc as u32);
                        }
                        *eax = (*eax & !0xFFFF) | (rc as u32 & 0xFFFF);
                        *flags &= !EFLAGS_CF;
                    }
                    return true;
                }
                let mut bounce = [0u8; 4096];
                let mut rem = count;
                let mut total = 0u32;
                while rem > 0 {
                    let chunk = if rem < 4096 { rem } else { 4096 };
                    let rc = os_syscall3(SYS_READ, h, bounce.as_mut_ptr() as u32, chunk);
                    if rc == -19 && total == 0 {
                        *eax &= !0xFFFF;
                        *flags &= !EFLAGS_CF;
                        return true;
                    }
                    if rc < 0 {
                        if total == 0 {
                            *eax = (*eax & !0xFFFF) | errno_to_dos(rc) as u32;
                            *flags |= EFLAGS_CF;
                            return true;
                        }
                        break;
                    }
                    let got = rc as u32;
                    if got == 0 {
                        break;
                    }
                    if let Some(flat_dst) = sel_flat_range(*ds, dst_off, got) {
                        vif::invalidate_written_range(flat_dst, got);
                        if overlaps_trapped_vga(flat_dst, got) {
                            write_dos_linear(flat_dst, &bounce[..got as usize]);
                        } else {
                            unsafe { copy_flat_to_sel(bounce.as_ptr() as u32, *ds, dst_off, got) };
                        }
                    } else {
                        unsafe { copy_flat_to_sel(bounce.as_ptr() as u32, *ds, dst_off, got) };
                    }
                    dst_off = dst_off.wrapping_add(got);
                    rem -= got;
                    total += got;
                    if got < chunk {
                        break;
                    }
                }
                *eax = (*eax & !0xFFFF) | (total & 0xFFFF);
                *flags &= !EFLAGS_CF;
                true
            }
        }
        // AH=40h: Write to file (BX=handle, CX=count, DS:(E)DX=buffer).
        0x40 => {
            let h = *ebx & 0xFFFF;
            if h == NULL_FILE_HANDLE {
                *eax = (*eax & !0xFFFF) | (*ecx & 0xFFFF);
                *flags &= !EFLAGS_CF;
                return true;
            }
            if h >= 3 && h < FAST_FILE_MAX {
                let slot = (dos_data().fast_file_table.as_mut_ptr() as u32) + h * 16;
                if unsafe { flat_read_u32(slot + 12) } & 1 != 0 {
                    *eax = (*eax & !0xFFFF) | 5; // access denied (read-only)
                    *flags |= EFLAGS_CF;
                    return true;
                }
            }
            let count = *ecx & 0xFFFF;
            if count == 0 {
                let rc = os_syscall3(SYS_WRITE, h, 0, 0);
                if rc == -19 {
                    return false;
                }
                if rc < 0 {
                    *eax = (*eax & !0xFFFF) | errno_to_dos(rc) as u32;
                    *flags |= EFLAGS_CF;
                } else {
                    *eax &= !0xFFFF;
                    *flags &= !EFLAGS_CF;
                }
                return true;
            }
            if is_vm86 {
                let src = ((*ds as u32) << 4).wrapping_add(*edx & 0xFFFF);
                if overlaps_trapped_vga(src, count) {
                    let mut bounce = [0u8; 4096];
                    let mut rem = count;
                    let mut total = 0u32;
                    while rem > 0 {
                        let chunk = if rem < 4096 { rem } else { 4096 };
                        read_dos_linear(src.wrapping_add(total), &mut bounce[..chunk as usize]);
                        let rc = os_syscall3(SYS_WRITE, h, bounce.as_ptr() as u32, chunk);
                        if rc == -19 && total == 0 {
                            return false;
                        }
                        if rc < 0 {
                            if total == 0 {
                                *eax = (*eax & !0xFFFF) | errno_to_dos(rc) as u32;
                                *flags |= EFLAGS_CF;
                                return true;
                            }
                            break;
                        }
                        let put = rc as u32;
                        rem -= put;
                        total += put;
                        if put < chunk {
                            break;
                        }
                    }
                    *eax = (*eax & !0xFFFF) | (total & 0xFFFF);
                    *flags &= !EFLAGS_CF;
                    return true;
                }
                let rc = os_syscall3(SYS_WRITE, h, src, count);
                if rc == -19 {
                    return false;
                }
                if rc < 0 {
                    *eax = (*eax & !0xFFFF) | errno_to_dos(rc) as u32;
                    *flags |= EFLAGS_CF;
                } else {
                    *eax = (*eax & !0xFFFF) | (rc as u32 & 0xFFFF);
                    *flags &= !EFLAGS_CF;
                }
                true
            } else {
                let mut bounce = [0u8; 4096];
                let mut src_off = if use32 { *edx } else { *edx & 0xFFFF };
                let mut rem = count;
                let mut total = 0u32;
                while rem > 0 {
                    let chunk = if rem < 4096 { rem } else { 4096 };
                    unsafe { copy_sel_to_flat(*ds, src_off, bounce.as_mut_ptr() as u32, chunk) };
                    let rc = os_syscall3(SYS_WRITE, h, bounce.as_ptr() as u32, chunk);
                    if rc == -19 && total == 0 {
                        return false;
                    }
                    if rc < 0 {
                        if total == 0 {
                            *eax = (*eax & !0xFFFF) | errno_to_dos(rc) as u32;
                            *flags |= EFLAGS_CF;
                            return true;
                        }
                        break;
                    }
                    let put = rc as u32;
                    src_off = src_off.wrapping_add(put);
                    rem -= put;
                    total += put;
                    if put < chunk {
                        break;
                    }
                }
                *eax = (*eax & !0xFFFF) | (total & 0xFFFF);
                *flags &= !EFLAGS_CF;
                true
            }
        }
        // AH=42h: Seek (BX=handle, AL=origin, CX:DX=signed offset) -> DX:AX=new pos.
        0x42 => {
            let h = *ebx & 0xFFFF;
            if h == NULL_FILE_HANDLE {
                *eax &= !0xFFFF;
                *edx &= !0xFFFF;
                *flags &= !EFLAGS_CF;
                return true;
            }
            let origin = (*eax & 0xFF) as u8;
            if origin > 2 {
                *eax = (*eax & !0xFFFF) | 1;
                *flags |= EFLAGS_CF;
                return true;
            }
            let off = (((*ecx & 0xFFFF) << 16) | (*edx & 0xFFFF)) as i32;
            if h >= 3 && h < FAST_FILE_MAX {
                let slot = (dos_data().fast_file_table.as_mut_ptr() as u32) + h * 16;
                let f = unsafe { flat_read_u32(slot + 12) };
                if f & 1 != 0 {
                    let size = unsafe { flat_read_u32(slot + 4) };
                    let pos = unsafe { flat_read_u32(slot + 8) };
                    let base: i64 = match origin {
                        0 => 0,
                        1 => pos as i64,
                        _ => size as i64,
                    };
                    let new_pos = base + off as i64;
                    if new_pos < 0 || new_pos > i32::MAX as i64 {
                        *eax = (*eax & !0xFFFF) | 6;
                        *flags |= EFLAGS_CF;
                        return true;
                    }
                    let new_pos = new_pos as u32;
                    unsafe {
                        flat_write_u32(slot + 8, new_pos);
                        flat_write_u32(slot + 12, f | 2);
                    }
                    *edx = (*edx & !0xFFFF) | ((new_pos >> 16) & 0xFFFF);
                    *eax = (*eax & !0xFFFF) | (new_pos & 0xFFFF);
                    *flags &= !EFLAGS_CF;
                    return true;
                }
            }
            let rc = os_syscall3(SYS_LSEEK, h, off as u32, origin as u32);
            if rc < 0 {
                *eax = (*eax & !0xFFFF) | if rc == -19 { 6 } else { errno_to_dos(rc) as u32 };
                *flags |= EFLAGS_CF;
            } else {
                let pos = rc as u32;
                *edx = (*edx & !0xFFFF) | ((pos >> 16) & 0xFFFF);
                *eax = (*eax & !0xFFFF) | (pos & 0xFFFF);
                *flags &= !EFLAGS_CF;
            }
            true
        }
        // AH=3Eh: Close file handle (BX=handle) via `SYS_CLOSE`.
        0x3E => {
            let h = *ebx & 0xFFFF;
            unmap_fast_file_slot(h, false);
            if h == NULL_FILE_HANDLE || h == EMS_DEVICE_HANDLE {
                let _ = psp_set_jft(h, 0xFF);
                *flags &= !EFLAGS_CF;
                return true;
            }
            let rc = os_syscall3(SYS_CLOSE, h, 0, 0);
            if rc < 0 {
                *eax = (*eax & !0xFFFF) | errno_to_dos(rc) as u32;
                *flags |= EFLAGS_CF;
            } else {
                if rc > 0 {
                    sft_clear_entry(h);
                }
                let _ = psp_set_jft(h, 0xFF);
                *flags &= !EFLAGS_CF;
            }
            true
        }
        // AH=44h: IOCTL (AL=00h device info, AL=07h output status, AL=08h/09h -> dfs).
        0x44 => {
            match (*eax & 0xFF) as u8 {
                0x00 => {
                    let h = *ebx & 0xFFFF;
                    if h == EMS_DEVICE_HANDLE {
                        *edx = (*edx & !0xFFFF) | 0x80;
                        *flags &= !EFLAGS_CF;
                        return true;
                    }
                    let mut st = [0u32; 3];
                    let rc = os_syscall3(SYS_FSTAT, h, st.as_mut_ptr() as u32, 0);
                    if rc == 0 && (st[2] & 2) != 0 {
                        let info = 0x80u32 | if h == 0 { 0x01 } else { 0x02 };
                        *edx = (*edx & !0xFFFF) | info;
                        *flags &= !EFLAGS_CF;
                    } else if rc == 0 && (st[2] & 1) != 0 {
                        let dev_info = (st[2] >> 8) & 0xFFFF;
                        *edx = (*edx & !0xFFFF) | 0x0040 | dev_info;
                        *flags &= !EFLAGS_CF;
                    } else {
                        *edx = (*edx & !0xFFFF) | 0x0042;
                        *flags &= !EFLAGS_CF;
                    }
                    true
                }
                0x07 => {
                    *eax = (*eax & !0xFF) | 0xFF;
                    *flags &= !EFLAGS_CF;
                    true
                }
                _ => dfs::handle_int21_dfs(is_vm86, use32, eax, ebx, ecx, edx, esi, edi, ds, es, flags),
            }
        }
        // AH=45h: Duplicate file handle (BX=handle) via `SYS_DUP`.
        0x45 => {
            let src = *ebx & 0xFFFF;
            unmap_fast_file_slot(src, true);
            let new_fd = os_syscall3(SYS_DUP, src, 0, 0);
            if new_fd < 0 {
                *eax = (*eax & !0xFFFF) | errno_to_dos(new_fd) as u32;
                *flags |= EFLAGS_CF;
            } else if !psp_set_jft(new_fd as u32, new_fd as u8) {
                let _ = os_syscall3(SYS_CLOSE, new_fd as u32, 0, 0);
                *eax = (*eax & !0xFFFF) | 4; // EMFILE
                *flags |= EFLAGS_CF;
            } else {
                *eax = (*eax & !0xFFFF) | (new_fd as u32 & 0xFFFF);
                *flags &= !EFLAGS_CF;
            }
            true
        }
        // AH=46h: Force duplicate file handle (BX=src, CX=dst) via `SYS_DUP2`.
        0x46 => {
            let src = *ebx & 0xFFFF;
            let dst = *ecx & 0xFFFF;
            if dst >= MAX_DOS_FDS {
                *eax = (*eax & !0xFFFF) | 6;
                *flags |= EFLAGS_CF;
                return true;
            }
            if dst != src {
                let psp_seg = dos_data().current_psp as u32;
                let max_files = unsafe { flat_read_u16((psp_seg << 4) + 0x32) } as u32;
                if dst >= max_files {
                    *eax = (*eax & !0xFFFF) | 6;
                    *flags |= EFLAGS_CF;
                    return true;
                }
                unmap_fast_file_slot(src, true);
                unmap_fast_file_slot(dst, false);
            }
            let rc = os_syscall3(SYS_DUP2, src, dst, 0);
            if rc < 0 {
                *eax = (*eax & !0xFFFF) | errno_to_dos(rc) as u32;
                *flags |= EFLAGS_CF;
            } else {
                if dst != src {
                    sft_clear_entry(dst);
                    let _ = psp_set_jft(dst, dst as u8);
                }
                *flags &= !EFLAGS_CF;
            }
            true
        }
        // AH=00h / AH=4Ch / AH=31h are handled before `handle_dos_int21` via
        // `loader::exec_terminate` in `dos_vm86_dispatch` / `dpmi_dispatch` /
        // `dpmi_chain_dispatch`.
        0x00 | 0x4C | 0x31 => {
            let status = match ah {
                0x00 => 0,
                0x31 => 0x0300 | (*eax & 0xFF),
                _ => *eax & 0xFF,
            };
            let _ = os_syscall3(SYS_EXIT, status, 0, 0);
            true
        }
        // AH=4Dh: Get return code of last child process (0 traps!).
        0x4D => {
            let status = crate::irq::dos_runtime().last_child_status;
            *eax = (*eax & !0xFFFF) | status as u32;
            *flags &= !EFLAGS_CF;
            true
        }
        // AH=38h: Get country info (all supported countries in Ring 3, 0 traps!).
        0x38 => {
            if (*edx & 0xFFFF) == 0xFFFF {
                *eax = (*eax & !0xFFFF) | 1;
                *flags |= EFLAGS_CF;
                return true;
            }
            let al = (*eax & 0xFF) as u8;
            let requested = if al == 0xFF { (*ebx & 0xFFFF) as u16 } else { al as u16 };
            let country = if requested == 0 {
                dos_data().country_id
            } else {
                requested
            };
            let cp = dos_data().codepage;
            let (date_order, currency, thousands, decimal, date_sep, curr_fmt, time24, list_sep): (
                u16, &[u8], u8, u8, u8, u8, u8, u8,
            ) = match country {
                1 => (0, b"$", b',', b'.', b'/', 0, 0, b','),
                7 => (1, if cp == 866 { b"\xE0\xE3\xA1." } else { b"RUB" }, 0xFF, b',', b'.', 3, 1, b';'),
                31 => (1, b"EUR", b'.', b',', b'-', 2, 1, b';'),
                39 => (1, b"EUR", b'.', b',', b'/', 2, 1, b';'),
                48 => (1, if cp == 852 { b"z\x88" } else { b"PLN" }, 0xFF, b',', b'.', 3, 1, b';'),
                49 => (1, b"EUR", b'.', b',', b'.', 3, 1, b';'),
                _ => {
                    *eax = (*eax & !0xFFFF) | 2;
                    *flags |= EFLAGS_CF;
                    return true;
                }
            };
            let mut data = [0u8; 32];
            data[0] = date_order as u8;
            data[1] = (date_order >> 8) as u8;
            let clen = currency.len().min(4);
            data[2..2 + clen].copy_from_slice(&currency[..clen]);
            data[7] = thousands;
            data[9] = decimal;
            data[11] = date_sep;
            data[13] = b':';
            data[15] = curr_fmt;
            data[16] = 2;
            data[17] = time24;
            let upcase = (0xF000u32 << 16) | u32::from(ROM_COUNTRY_UPCASE_OFF);
            data[18..22].copy_from_slice(&upcase.to_le_bytes());
            data[22] = list_sep;
            if is_vm86 {
                let dst = ((*ds as u32) << 4).wrapping_add(*edx & 0xFFFF);
                for i in 0..32u32 {
                    unsafe { flat_write_u8(dst + i, data[i as usize]) };
                }
            } else {
                let off = if unsafe { flat_read_u8(DPMI_CLIENT_USE32) } != 0 {
                    *edx
                } else {
                    *edx & 0xFFFF
                };
                unsafe { copy_flat_to_sel(data.as_ptr() as u32, *ds, off, 32) };
            }
            *ebx = (*ebx & !0xFFFF) | country as u32;
            *eax = (*eax & !0xFFFF) | country as u32;
            *flags &= !EFLAGS_CF;
            true
        }
        // AH=50h: Set current PSP (VM86: 0 traps; PM: Ring-3 psp_cache / LDT).
        0x50 => {
            let bx = (*ebx & 0xFFFF) as u16;
            let mut seg = bx;
            if !is_vm86 {
                if dos_data().win16_mode != 0 {
                    if bx & 7 == 7 {
                        if let Some(d) = ldt_read_idx((bx >> 3) as u32) {
                            let base = desc_base(d);
                            if (d & (1 << 47)) != 0
                                && (d & (1 << 43)) == 0
                                && (base & 15) == 0
                                && base < 0x100000
                                && desc_limit(d) >= 0xFF
                            {
                                seg = (base >> 4) as u16;
                            }
                        }
                    }
                } else {
                    for i in 0..DLL_PSP_CACHE_SLOTS {
                        let addr = (dos_data().psp_cache.as_ptr() as u32) + (i as u32) * 4;
                        let s = unsafe { flat_read_u16(addr) };
                        let sel = unsafe { flat_read_u16(addr + 2) };
                        if sel != 0 && sel == bx {
                            seg = s;
                            break;
                        }
                    }
                }
            }
            dos_data().current_psp = seg;
            *flags &= !EFLAGS_CF;
            true
        }
        // AH=51h / AH=62h: Get current PSP (VM86: 0 traps; PM: Ring-3 psp_cache / LDT).
        0x51 | 0x62 => {
            let psp_seg = dos_data().current_psp;
            let out: u16 = if is_vm86 {
                psp_seg
            } else {
                let mut found = 0u16;
                let mut free_slot: Option<u32> = None;
                for i in 0..DLL_PSP_CACHE_SLOTS {
                    let addr = (dos_data().psp_cache.as_ptr() as u32) + (i as u32) * 4;
                    let s = unsafe { flat_read_u16(addr) };
                    let sel = unsafe { flat_read_u16(addr + 2) };
                    if sel != 0 && s == psp_seg {
                        found = sel;
                        break;
                    }
                    if sel == 0 && free_slot.is_none() {
                        free_slot = Some(addr);
                    }
                }
                if found == 0 && dos_data().win16_mode != 0 {
                    let target_base = (psp_seg as u32) << 4;
                    for idx in 1..256u32 {
                        if let Some(d) = ldt_read_idx(idx) {
                            if (d & (1 << 47)) != 0
                                && (d & (1 << 43)) == 0
                                && desc_base(d) == target_base
                                && desc_limit(d) >= 0xFF
                            {
                                found = ((idx as u16) << 3) | 7;
                                break;
                            }
                        }
                    }
                }
                if found == 0 {
                    let desc = make_data_desc_ex((psp_seg as u32) << 4, 0xFF, false);
                    if let Some(idx) = ldt_alloc_range(1, desc) {
                        found = ((idx as u16) << 3) | 7;
                        if let Some(addr) = free_slot {
                            unsafe {
                                flat_write_u16(addr, psp_seg);
                                flat_write_u16(addr + 2, found);
                            }
                        }
                    }
                }
                found
            };
            *ebx = (*ebx & !0xFFFF) | out as u32;
            *flags &= !EFLAGS_CF;
            true
        }
        // AH=66h AL=01h: Get global code page (0 traps!). AL=02h falls back to kernel for font swap.
        0x66 => {
            if (*eax & 0xFF) == 0x01 {
                *ebx = (*ebx & !0xFFFF) | dos_data().codepage as u32;
                *edx = (*edx & !0xFFFF) | dos_data().oem_codepage as u32;
                *flags &= !EFLAGS_CF;
                true
            } else {
                false
            }
        }
        // AH=55h: Create child PSP (DX=child seg, SI=top of mem) — pure MCB+PSP (0 traps!).
        0x55 => {
            let child = (*edx & 0xFFFF) as u16;
            let top = (*esi & 0xFFFF) as u16;
            let parent_seg = dos_data().current_psp;
            let parent_base = (parent_seg as u32) << 4;
            let lol = dos_data().lol;
            let head = unsafe { flat_read_u16(lol.wrapping_sub(2)) };
            let mem = FlatMcbMem;
            let is_psp = unsafe {
                flat_read_u8(parent_base) == 0xCD && flat_read_u8(parent_base + 1) == 0x20
            };
            let allocated = head != 0
                && dos_abi::mcb::range_owned_by(&mem, head, parent_seg, child, top);
            if !is_psp || !allocated || top < child.saturating_add(0x10) || top > 0xA000 {
                *eax = (*eax & !0xFFFF) | 9;
                *flags |= EFLAGS_CF;
                return true;
            }
            let child_base = (child as u32) << 4;
            unsafe {
                // Copy parent's 256-byte PSP to child.
                for k in 0..256u32 {
                    flat_write_u8(child_base + k, flat_read_u8(parent_base + k));
                }
                flat_write_u16(child_base + 0x02, top);
                flat_write_u32(child_base + 0x0A, flat_read_u32(0x22 * 4));
                flat_write_u32(child_base + 0x0E, flat_read_u32(0x23 * 4));
                flat_write_u32(child_base + 0x12, flat_read_u32(0x24 * 4));
                flat_write_u16(child_base + 0x16, parent_seg);
                for k in 0..20u32 {
                    flat_write_u8(child_base + 0x18 + k, 0xFF);
                }
                let parent_max = flat_read_u16(parent_base + 0x32).min(20) as u32;
                let pj_off = flat_read_u16(parent_base + 0x34) as u32;
                let pj_seg = flat_read_u16(parent_base + 0x36) as u32;
                let pj_addr = (pj_seg << 4).wrapping_add(pj_off);
                if parent_max != 0 && pj_addr <= 0x100000 - parent_max {
                    for k in 0..parent_max {
                        flat_write_u8(child_base + 0x18 + k, flat_read_u8(pj_addr + k));
                    }
                }
                flat_write_u16(child_base + 0x32, 20);
                flat_write_u16(child_base + 0x34, 0x0018);
                flat_write_u16(child_base + 0x36, child);
                // Previous PSP pointer at +38h, empty default FCBs at +5Ch and +6Ch.
                flat_write_u32(child_base + 0x38, (parent_seg as u32) << 16);
                for fcb_off in [0x5Cu32, 0x6Cu32] {
                    flat_write_u8(child_base + fcb_off, 0);
                    for k in 1..12u32 {
                        flat_write_u8(child_base + fcb_off + k, b' ');
                    }
                }
                dos_data().current_psp = child;
            }
            *flags &= !EFLAGS_CF;
            true
        }
        // AH=57h: Get/Set File Date and Time (AL=0 get, AL=1 set, BX=handle).
        0x57 => {
            let al = (*eax & 0xFF) as u8;
            let h = *ebx & 0xFFFF;
            if al == 0 {
                let mut st = [0u32; 3];
                let rc = os_syscall3(SYS_FSTAT, h, st.as_mut_ptr() as u32, 0);
                let (time, date) = if rc == 0 && (st[2] & 1) != 0 && st[1] != 0 {
                    local_unix_to_dos_datetime(st[1])
                } else {
                    let mut ts = [0u32; 2];
                    let _ = os_syscall3(SYS_CLOCK_GETTIME, 0, ts.as_mut_ptr() as u32, 0);
                    let (year, month, day, _) = unix_to_dos_date(ts[0]);
                    let (hour, min, sec, _) = bda_time_of_day();
                    let t = ((hour as u16) << 11) | ((min as u16) << 5) | ((sec as u16) / 2);
                    let d = ((year.saturating_sub(1980)) << 9) | ((month as u16) << 5) | (day as u16);
                    (t, d)
                };
                *ecx = (*ecx & !0xFFFF) | time as u32;
                *edx = (*edx & !0xFFFF) | date as u32;
                *flags &= !EFLAGS_CF;
                true
            } else if al == 1 {
                let rc = match dos_datetime_to_local_unix(*ecx as u16, *edx as u16) {
                    Some(local) => os_syscall3(SYS_FUTIMENS, h, local, 0),
                    None => -22,
                };
                if rc == 0 {
                    *flags &= !EFLAGS_CF;
                } else {
                    *eax = (*eax & !0xFFFF) | errno_to_dos(rc) as u32;
                    *flags |= EFLAGS_CF;
                }
                true
            } else {
                *eax = (*eax & !0xFFFF) | 1;
                *flags |= EFLAGS_CF;
                true
            }
        }
        // AH=67h: Set Handle Count (BX=requested) — pure MCB + PSP (0 traps!).
        0x67 => {
            let requested = *ebx & 0xFFFF;
            if requested <= 20 {
                *flags &= !EFLAGS_CF;
                return true;
            }
            if requested > MAX_DOS_FDS {
                *eax = (*eax & !0xFFFF) | 8; // insufficient memory
                *flags |= EFLAGS_CF;
                return true;
            }
            let psp_seg = dos_data().current_psp;
            let psp_base = (psp_seg as u32) << 4;
            let old_count = unsafe { flat_read_u16(psp_base + 0x32) } as u32;
            let old_off = unsafe { flat_read_u16(psp_base + 0x34) } as u32;
            let old_seg = unsafe { flat_read_u16(psp_base + 0x36) };
            let old_addr = ((old_seg as u32) << 4) + old_off;
            let old_external = if old_off == 0x0018 && old_seg == psp_seg {
                None
            } else {
                Some(old_seg)
            };
            let paras = ((requested + 15) / 16) as u16;
            let lol = dos_data().lol;
            let head = unsafe { flat_read_u16(lol.wrapping_sub(2)) };
            let strategy = dos_data().alloc_strategy;
            let mut mem = FlatMcbMem;
            match dos_abi::mcb::alloc(&mut mem, head, psp_seg, paras, strategy) {
                Ok(new_seg) => {
                    let new_addr = (new_seg as u32) << 4;
                    let mut i = 0u32;
                    while i < requested {
                        unsafe { flat_write_u8(new_addr + i, 0xFF) };
                        i += 1;
                    }
                    let copy_n = if old_count < requested { old_count } else { requested };
                    let mut j = 0u32;
                    while j < copy_n {
                        let b = unsafe { flat_read_u8(old_addr + j) };
                        unsafe { flat_write_u8(new_addr + j, b) };
                        j += 1;
                    }
                    unsafe {
                        flat_write_u16(psp_base + 0x32, requested as u16);
                        flat_write_u16(psp_base + 0x34, 0);
                        flat_write_u16(psp_base + 0x36, new_seg);
                    }
                    if let Some(ext_seg) = old_external {
                        let _ = dos_abi::mcb::free(&mut mem, head, ext_seg);
                    }
                    *flags &= !EFLAGS_CF;
                }
                Err(_) => {
                    *eax = (*eax & !0xFFFF) | 8;
                    *flags |= EFLAGS_CF;
                }
            }
            true
        }
        // AH=68h / AH=6Ah: Commit / Flush file via `SYS_FSYNC`.
        0x68 | 0x6A => {
            let h = *ebx & 0xFFFF;
            let rc = if h == NULL_FILE_HANDLE {
                0
            } else {
                os_syscall3(SYS_FSYNC, h, 0, 0)
            };
            if rc == 0 {
                *flags &= !EFLAGS_CF;
            } else {
                *eax = (*eax & !0xFFFF) | errno_to_dos(rc) as u32;
                *flags |= EFLAGS_CF;
            }
            true
        }
        // AH=5Ch: Lock/Unlock byte range via `SYS_FCNTL(F_SETLK)`.
        0x5C => {
            let al = (*eax & 0xFF) as u8;
            if al > 1 {
                *eax = (*eax & !0xFFFF) | 1;
                *flags |= EFLAGS_CF;
                return true;
            }
            let start = ((*ecx & 0xFFFF) << 16) | (*edx & 0xFFFF);
            let len = ((*esi & 0xFFFF) << 16) | (*edi & 0xFFFF);
            let l_type: u16 = if al == 1 { 2 } else { 1 }; // F_UNLCK=2, F_WRLCK=1
            let flock: [u32; 4] = [l_type as u32, start, len, 0];
            let rc = os_syscall3(SYS_FCNTL, *ebx & 0xFFFF, 6, flock.as_ptr() as u32);
            if rc < 0 {
                *eax = (*eax & !0xFFFF) | errno_to_dos(rc) as u32;
                *flags |= EFLAGS_CF;
            } else {
                *flags &= !EFLAGS_CF;
            }
            true
        }
        // AH=2Eh: Set verify flag (AL=0/1).
        0x2E => {
            unsafe { core::ptr::write(core::ptr::addr_of_mut!(VERIFY_FLAG), (*eax & 1) as u8) };
            true
        }
        // AH=54h: Get verify flag -> AL.
        0x54 => {
            let v = unsafe { core::ptr::read(core::ptr::addr_of!(VERIFY_FLAG)) } as u32;
            *eax = (*eax & !0xFF) | v;
            true
        }
        // AH=30h: Get DOS version (DOS 5.00).
        0x30 => {
            *eax = (*eax & !0xFFFF) | 0x0005;
            *ebx = 0;
            *ecx = 0;
            true
        }
        // AH=33h: Get/Set Ctrl-Break check state.
        0x33 => match (*eax & 0xFF) as u8 {
            0x00 => {
                *edx &= !0xFF;
                *flags &= !EFLAGS_CF;
                true
            }
            0x01 => {
                *flags &= !EFLAGS_CF;
                true
            }
            _ => false,
        },
        // AH=34h: Get INDOS flag pointer -> ES:BX.
        0x34 => {
            let indos = dos_data().indos_flag;
            if is_vm86 {
                let psp_base = indos.wrapping_sub(0xFE);
                *es = (psp_base >> 4) as u16;
                *ebx = (*ebx & !0xFFFF) | 0x00FE;
            } else {
                *es = LOW_MEM_SEL;
                *ebx = indos;
            }
            true
        }
        // AH=25h: Set interrupt vector (AL=vec, DS:(E)DX=handler).
        0x25 => {
            let v = *eax & 0xFF;
            if is_vm86 {
                unsafe {
                    flat_write_u16(v * 4, (*edx & 0xFFFF) as u16);
                    flat_write_u16(v * 4 + 2, *ds);
                }
            } else {
                let off = if use32 { *edx } else { *edx & 0xFFFF };
                unsafe {
                    flat_write_u32(crate::irq::pm_vectors_addr() + v * 8, off);
                    flat_write_u16(crate::irq::pm_vectors_addr() + v * 8 + 4, *ds);
                }
            }
            true
        }
        // AH=35h: Get interrupt vector (AL=vec) -> ES:(E)BX.
        0x35 => {
            let v = *eax & 0xFF;
            if is_vm86 {
                let off = unsafe { flat_read_u16(v * 4) } as u32;
                let seg = unsafe { flat_read_u16(v * 4 + 2) };
                *es = seg;
                *ebx = (*ebx & !0xFFFF) | off;
            } else {
                let off = unsafe { flat_read_u32(crate::irq::pm_vectors_addr() + v * 8) };
                let sel = unsafe { flat_read_u16(crate::irq::pm_vectors_addr() + v * 8 + 4) };
                *es = sel;
                if use32 {
                    *ebx = off;
                } else {
                    *ebx = (*ebx & !0xFFFF) | (off & 0xFFFF);
                }
            }
            true
        }
        // AX=6F00h: RetroOS kernel log line reader (BX=index, ES:DI=buf -> CX=len).
        0x6F if (*eax & 0xFF) == 0x00 => {
            let idx = *ebx & 0xFFFF;
            let n = raw_os_syscall3(SYS_KLOG, idx, 0, 0);
            if n < 0 {
                *flags |= EFLAGS_CF;
            } else {
                let len = (n as usize).min(512);
                let ipc = arch_abi::landing::IPC_VA as usize as *const u8;
                let slice = unsafe { core::slice::from_raw_parts(ipc, len) };
                dfs::write_guest_bytes(is_vm86, use32, *es, *edi, slice);
                *ecx = (*ecx & !0xFFFF) | (len as u32);
                *flags &= !EFLAGS_CF;
            }
            true
        }
        0x71 => lfn::handle_int21_lfn(is_vm86, use32, eax, ebx, ecx, edx, esi, edi, ds, es, flags),
        _ => {
            let handled = dfs::handle_int21_dfs(is_vm86, use32, eax, ebx, ecx, edx, esi, edi, ds, es, flags);
            if handled && (*flags & EFLAGS_CF) != 0 {
                dos_data().last_error = (*eax & 0xFFFF) as u16;
            }
            handled
        }
    }
}

fn make_desc_ex(base: u32, limit: u32, access: u8, big: bool) -> u64 {
    let mut d: u64 = (limit & 0xFFFF) as u64;
    d |= ((base & 0xFFFF) as u64) << 16;
    d |= (((base >> 16) & 0xFF) as u64) << 32;
    d |= (access as u64) << 40;
    d |= (((limit >> 16) & 0x0F) as u64) << 48;
    if big {
        d |= 1u64 << 54;
    }
    d |= (((base >> 24) & 0xFF) as u64) << 56;
    d
}

/// Complete Ring-3 DPMI mode-switch entry (`CALL FAR F000:B968` from VM86).
fn dos_dpmi_enter(frame: &mut TrapFrame16, rm_ss: u32, rm_sp: u32) -> u32 {
    unsafe { flat_write_u8(dos_abi::LOWMEM_IPX_ESR_ADDR + 12, 0) };
    const CLIENT_CS_LDT_IDX: u32 = 16;
    const CLIENT_DS_LDT_IDX: u32 = 17;
    const PSP_LDT_IDX: u32 = 18;
    const CLIENT_SS_LDT_IDX: u32 = 19;
    const PSP_SEL: u16 = ((PSP_LDT_IDX as u16) << 3) | 7;
    const CLIENT_SS_SEL: u16 = ((CLIENT_SS_LDT_IDX as u16) << 3) | 7;

    let use32 = (frame.eax & 0xFFFF) != 0;
    let ret_cs = frame.cs;
    let real_ss = (rm_ss & 0xFFFF) as u16;
    let real_sp = (rm_sp as u16).wrapping_add(4);
    let rm_ds = frame.ds;
    let rm_psp = dos_data().current_psp;

    let (owner, mem_start) = extmem::alloc_dpmi_owner();
    let d = dos_data();
    d.dpmi_active = 1;
    crate::gp::sync_passthrough();
    d.dpmi_owner = owner;
    d.dpmi_mem_start = mem_start;
    unsafe {
        flat_write_u8(DPMI_CLIENT_USE32, u8::from(use32));
    }

    // Install initial CWSDPMI-layout client descriptors at LDT[16..19].
    let _ = ldt_write_idx(CLIENT_CS_LDT_IDX, make_desc_ex((ret_cs as u32) << 4, 0xFFFF, 0xFA, false));
    let _ = ldt_write_idx(CLIENT_DS_LDT_IDX, make_desc_ex((rm_ds as u32) << 4, 0xFFFF, 0xF2, false));
    let psp_base = (rm_psp as u32) << 4;
    let _ = ldt_write_idx(PSP_LDT_IDX, make_desc_ex(psp_base, 0xFFFF, 0xF2, false));
    let _ = ldt_write_idx(CLIENT_SS_LDT_IDX, make_desc_ex((real_ss as u32) << 4, 0xFFFF, 0xF2, use32));

    // Seed Ring-3 PSP cache with (rm_psp, PSP_SEL).
    let psp_cache = dos_data().psp_cache.as_mut_ptr() as u32;
    for i in 0..DLL_PSP_CACHE_SLOTS {
        unsafe { flat_write_u32(psp_cache + (i as u32) * 4, 0) };
    }
    unsafe {
        flat_write_u16(psp_cache, rm_psp);
        flat_write_u16(psp_cache + 2, PSP_SEL);
    }

    // One-shot DPMI 4.1 conversion of PSP[0x2C] env segment -> LDT selector.
    let env_seg = unsafe { flat_read_u16(psp_base + 0x2C) };
    let mut env_ldt_idx = 0u32;
    if env_seg != 0 {
        let env_desc = make_desc_ex((env_seg as u32) << 4, 0xFFFF, 0xF2, false);
        if let Some(idx) = ldt_alloc_range(1, env_desc) {
            let env_sel = ((idx << 3) | 7) as u16;
            unsafe { flat_write_u16(psp_base + 0x2C, env_sel) };
            env_ldt_idx = idx;
        }
    }

    // Install crate::irq::pm_vectors_addr() for 16-bit PMDOS INT 21h (INT 10h and INT 33h run in DOS.DLL).
    unsafe {
        if !use32 {
            flat_write_u32(crate::irq::pm_vectors_addr() + 0x21 * 8, DLL_CHAIN_INT21_OFF);
            flat_write_u16(crate::irq::pm_vectors_addr() + 0x21 * 8 + 4, USER_INT_SEL);
        }
    }

    // Publish DPMI client metadata in DosDllData and attach kernel VIF state + VIF=1.
    {
        let d = dos_data();
        d.dpmi_exc_depth = 0;
        d.dpmi_saved_rm_psp = rm_psp;
        d.dpmi_saved_rm_env = env_seg;
        d.dpmi_env_ldt_idx = env_ldt_idx as u16;
        d.dpmi_client_use32 = u8::from(use32);
    }
    vif::reset();
    let _ = os_syscall3(SYS_MODIFY_LDT, 4, u32::from(use32), 0);

    // Pack CLIENT_SS_SEL (low 16) and real_sp (high 16) into `frame.vector` for `dos_vm86_32`.
    frame.vector = (CLIENT_SS_SEL as u32) | ((real_sp as u32) << 16);
    0xFFFF_FFFF
}

/// Ring-3 Microsoft Mouse driver (`INT 33h`) shared by VM86 and PM clients.
fn mouse_erase_cursor(m: &mut SharedMouseState) {
    if m.drawn_at != 0xFFFF {
        let cell = 0xB8000u32 + (m.drawn_at as u32) * 2 + 1;
        unsafe { flat_write_u8(cell, m.saved_attr) };
        m.drawn_at = 0xFFFF;
    }
}

fn mouse_render_if_visible(m: &mut SharedMouseState) {
    if m.show_count > 0 {
        return;
    }
    let mode = unsafe { flat_read_u8(0x0449) };
    if !matches!(mode, 0..=3 | 7) {
        m.drawn_at = 0xFFFF;
        return;
    }
    let col = (m.x >> 3) as u32;
    let row = (m.y >> 3) as u32;
    if col >= 80 || row >= 25 {
        return;
    }
    let offset = (row * 80 + col) as u16;
    if m.drawn_at == offset {
        return;
    }
    mouse_erase_cursor(m);
    let cell = 0xB8000u32 + (offset as u32) * 2 + 1;
    m.saved_attr = unsafe { flat_read_u8(cell) };
    unsafe { flat_write_u8(cell, m.saved_attr ^ 0x77) };
    m.drawn_at = offset;
}

fn handle_int33(
    is_vm86: bool,
    use32: bool,
    eax: &mut u32,
    ebx: &mut u32,
    ecx: &mut u32,
    edx: &mut u32,
    es: u16,
) {
    let m = unsafe { &mut *(DLL_MOUSE_STATE_ADDR as *mut SharedMouseState) };
    if m.initialized == 0 {
        *m = SharedMouseState::reset_state();
    }
    let ax = (*eax & 0xFFFF) as u16;
    match ax {
        0x0000 => {
            mouse_erase_cursor(m);
            *m = SharedMouseState::reset_state();
            *eax = (*eax & !0xFFFF) | 0xFFFF;
            *ebx = (*ebx & !0xFFFF) | 2;
        }
        0x0001 => {
            m.show_count = m.show_count.saturating_sub(1);
            mouse_render_if_visible(m);
        }
        0x0002 => {
            if m.show_count <= 0 {
                mouse_erase_cursor(m);
            }
            m.show_count = m.show_count.saturating_add(1);
        }
        0x0003 => {
            *ebx = (*ebx & !0xFFFF) | m.buttons as u32;
            *ecx = (*ecx & !0xFFFF) | (m.x as u16) as u32;
            *edx = (*edx & !0xFFFF) | (m.y as u16) as u32;
        }
        0x0004 => {
            m.x = ((*ecx & 0xFFFF) as i16).clamp(m.min_x, m.max_x);
            m.y = ((*edx & 0xFFFF) as i16).clamp(m.min_y, m.max_y);
            mouse_render_if_visible(m);
        }
        0x0005 | 0x0006 => {
            let button = (*ebx & 0xFFFF) as usize;
            *eax = (*eax & !0xFFFF) | m.buttons as u32;
            let (count, x, y) = if button < 3 && ax == 0x0005 {
                let c = m.press_count[button];
                m.press_count[button] = 0;
                (c, m.last_press_x[button], m.last_press_y[button])
            } else if button < 3 {
                let c = m.release_count[button];
                m.release_count[button] = 0;
                (c, m.last_release_x[button], m.last_release_y[button])
            } else {
                (0, m.x, m.y)
            };
            *ebx = (*ebx & !0xFFFF) | count as u32;
            *ecx = (*ecx & !0xFFFF) | (x as u16) as u32;
            *edx = (*edx & !0xFFFF) | (y as u16) as u32;
        }
        0x0007 => {
            let (a, b) = ((*ecx & 0xFFFF) as i16, (*edx & 0xFFFF) as i16);
            m.min_x = a.min(b);
            m.max_x = a.max(b);
            m.x = m.x.clamp(m.min_x, m.max_x);
        }
        0x0008 => {
            let (a, b) = ((*ecx & 0xFFFF) as i16, (*edx & 0xFFFF) as i16);
            m.min_y = a.min(b);
            m.max_y = a.max(b);
            m.y = m.y.clamp(m.min_y, m.max_y);
        }
        0x000B => {
            let dx = m.accum_dx;
            let dy = m.accum_dy;
            m.accum_dx = 0;
            m.accum_dy = 0;
            *ecx = (*ecx & !0xFFFF) | (dx as i16 as u16) as u32;
            *edx = (*edx & !0xFFFF) | (dy as i16 as u16) as u32;
        }
        0x000C => {
            m.cb_mask = (*ecx & 0xFFFF) as u16;
            m.cb_seg = es;
            m.cb_off = if !is_vm86 && use32 { *edx } else { *edx & 0xFFFF };
            m.cb_is_pm = u8::from(!is_vm86);
            m.pending_cond = 0;
        }
        _ => {}
    }
}

fn vm86_exec_caller(frame: &TrapFrame16, rm_ss: u32, rm_sp: u32) -> loader::ExecCaller {
    let mut regs = arch_abi::Regs::empty();
    regs.rax = u64::from(frame.eax);
    regs.rbx = u64::from(frame.ebx);
    regs.rcx = u64::from(frame.ecx);
    regs.rdx = u64::from(frame.edx);
    regs.rsi = u64::from(frame.esi);
    regs.rdi = u64::from(frame.edi);
    regs.rbp = u64::from(frame.ebp);
    regs.ds = u64::from(frame.ds);
    regs.es = u64::from(frame.es);
    regs.fs = u64::from(frame.fs);
    regs.gs = u64::from(frame.gs);
    regs.frame.cs = u64::from(frame.cs);
    regs.frame.rip = u64::from(frame.ip);
    regs.frame.ss = u64::from(rm_ss as u16);
    regs.frame.rsp = u64::from((rm_sp as u16).wrapping_add(6));
    let fl = (u32::from(frame.flags) & !EFLAGS_CF & !arch_abi::eflags::TF_FLAG)
        | arch_abi::eflags::VM_FLAG
        | arch_abi::eflags::IF_FLAG
        | 0x2
        | (1 << arch_abi::eflags::IOPL_SHIFT);
    regs.frame.rflags = u64::from(fl);
    loader::ExecCaller {
        is_vm86: true,
        use32: false,
        regs,
        dll_sp: dos_data().sp.wrapping_add(16),
        bridge_sp: unsafe { flat_read_u16(dos_abi::LOWMEM_VM86_SP_ADDR) }.wrapping_add(54),
    }
}

fn pm_exec_caller(frame: &TrapFrame, client_ss: u16, raw_esp: u32, use32: bool) -> loader::ExecCaller {
    let mut regs = arch_abi::Regs::empty();
    regs.rax = u64::from(frame.eax);
    regs.rbx = u64::from(frame.ebx);
    regs.rcx = u64::from(frame.ecx);
    regs.rdx = u64::from(frame.edx);
    regs.rsi = u64::from(frame.esi);
    regs.rdi = u64::from(frame.edi);
    regs.rbp = u64::from(frame.ebp);
    regs.ds = u64::from(frame.ds);
    regs.es = u64::from(frame.es);
    regs.fs = u64::from(frame.fs);
    regs.gs = u64::from(frame.gs);
    regs.frame.cs = u64::from(frame.cs as u16);
    regs.frame.rip = u64::from(frame.eip);
    regs.frame.ss = u64::from(client_ss);
    regs.frame.rsp = u64::from(raw_esp.wrapping_add(56));
    let vif = if (frame.eflags & arch_abi::eflags::IF_FLAG) != 0 {
        arch_abi::eflags::VIF_FLAG
    } else {
        0
    };
    let fl = (frame.eflags & !EFLAGS_CF & !arch_abi::eflags::TF_FLAG & !arch_abi::eflags::VM_FLAG)
        | arch_abi::eflags::IF_FLAG
        | 0x2
        | vif;
    regs.frame.rflags = u64::from(fl);
    loader::ExecCaller {
        is_vm86: false,
        use32,
        regs,
        dll_sp: dos_data().sp.wrapping_add(68),
        bridge_sp: unsafe { flat_read_u16(dos_abi::LOWMEM_VM86_SP_ADDR) },
    }
}

fn pm16_chain_exec_caller(frame: &TrapFrame16, client_ss: u16, raw_esp: u32) -> loader::ExecCaller {
    let mut regs = arch_abi::Regs::empty();
    regs.rax = u64::from(frame.eax);
    regs.rbx = u64::from(frame.ebx);
    regs.rcx = u64::from(frame.ecx);
    regs.rdx = u64::from(frame.edx);
    regs.rsi = u64::from(frame.esi);
    regs.rdi = u64::from(frame.edi);
    regs.rbp = u64::from(frame.ebp);
    regs.ds = u64::from(frame.ds);
    regs.es = u64::from(frame.es);
    regs.fs = u64::from(frame.fs);
    regs.gs = u64::from(frame.gs);
    regs.frame.cs = u64::from(frame.cs);
    regs.frame.rip = u64::from(frame.ip);
    regs.frame.ss = u64::from(client_ss);
    regs.frame.rsp = u64::from(raw_esp.wrapping_add(50));
    let vif = if (u32::from(frame.flags) & arch_abi::eflags::IF_FLAG) != 0 {
        arch_abi::eflags::VIF_FLAG
    } else {
        0
    };
    let fl = (u32::from(frame.flags) & !EFLAGS_CF & !arch_abi::eflags::TF_FLAG)
        | arch_abi::eflags::IF_FLAG
        | 0x2
        | vif;
    regs.frame.rflags = u64::from(fl);
    loader::ExecCaller {
        is_vm86: false,
        use32: false,
        regs,
        dll_sp: dos_data().sp.wrapping_add(68),
        bridge_sp: unsafe { flat_read_u16(dos_abi::LOWMEM_VM86_SP_ADDR) },
    }
}

/// Rust dispatcher for VM86 software interrupts bridged via `rm_to_dll_16`.
/// Returns `0` if handled in Ring 3, `1` for RETF, `0xFFFF_FFFF` for DPMI enter,
/// or `ROM_VEC_OFF + vec` to fall back to kernel.
#[unsafe(no_mangle)]
extern "C" fn dos_vm86_dispatch(frame: &mut TrapFrame16, rm_ss: u32, rm_sp: u32) -> u32 {
    let vec = (frame.vector & 0xFF) as u8;
    if vec == 0x13 {
        disk::int13(frame);
        return 0;
    }
    if vec == 0x14 {
        let mut eax = frame.eax;
        if uart::int14(&mut eax, frame.edx) {
            let now_ns = crate::irq::fallback_now_ns();
            crate::irq::chipset_mut(now_ns).vpic.raise(4);
        }
        frame.eax = eax;
        return 0;
    }
    if vec == 0x15 {
        let ah = ((frame.eax >> 8) & 0xFF) as u8;
        match ah {
            0x84 => match (frame.edx & 0xFFFF) as u16 {
                0 => {
                    frame.eax = (frame.eax & !0xFF) | 0xF0;
                    frame.flags &= !1;
                }
                1 => {
                    frame.eax &= !0xFFFF;
                    frame.ebx &= !0xFFFF;
                    frame.ecx &= !0xFFFF;
                    frame.edx &= !0xFFFF;
                    frame.flags &= !1;
                }
                _ => {
                    frame.eax = (frame.eax & !0xFF00) | 0x8600;
                    frame.flags |= 1;
                }
            },
            0x87 => {
                let gdt = ((frame.es as u32) << 4).wrapping_add(frame.esi & 0xFFFF);
                let base = |desc: u32| -> u32 {
                    let d = gdt.wrapping_add(desc);
                    unsafe {
                        u32::from(flat_read_u16(d + 2))
                            | (u32::from(flat_read_u8(d + 4)) << 16)
                            | (u32::from(flat_read_u8(d + 7)) << 24)
                    }
                };
                let src = base(0x10);
                let dst = base(0x18);
                let len = ((frame.ecx & 0xFFFF) as usize) * 2;
                if len > 0 {
                    unsafe { core::ptr::copy(src as *const u8, dst as *mut u8, len) };
                }
                frame.eax &= !0xFF00;
                frame.flags &= !1;
            }
            0x89 => {
                frame.eax = (frame.eax & !0xFF00) | 0x8600;
                frame.flags |= 1;
            }
            _ => {}
        }
        return 0;
    }
    if vec == 0x1A {
        let ah = ((frame.eax >> 8) & 0xFF) as u8;
        let bcd = |v: u8| -> u32 { u32::from(((v / 10) << 4) | (v % 10)) };
        match ah {
            0x02 => {
                let mut ts = [0u32; 2];
                let _ = os_syscall3(SYS_CLOCK_GETTIME, 0, ts.as_mut_ptr() as u32, 0);
                let day_secs = ts[0] % 86_400;
                let hour = ((day_secs / 3600) % 24) as u8;
                let min = ((day_secs / 60) % 60) as u8;
                let sec = (day_secs % 60) as u8;
                frame.ecx = (frame.ecx & !0xFFFF) | (bcd(hour) << 8) | bcd(min);
                frame.edx = (frame.edx & !0xFFFF) | (bcd(sec) << 8);
                frame.flags &= !1;
            }
            0x04 => {
                let mut ts = [0u32; 2];
                let _ = os_syscall3(SYS_CLOCK_GETTIME, 0, ts.as_mut_ptr() as u32, 0);
                let (year, month, day, _dow) = unix_to_dos_date(ts[0]);
                frame.ecx = (frame.ecx & !0xFFFF)
                    | (bcd((year / 100) as u8) << 8)
                    | bcd((year % 100) as u8);
                frame.edx = (frame.edx & !0xFFFF) | (bcd(month) << 8) | bcd(day);
                frame.flags &= !1;
            }
            _ => {}
        }
        return 0;
    }
    if vec == 0xFA {
        let ch = (frame.eax & 0xFF) as u8;
        let out = if ch >= 0x80 {
            dos_data().upcase_hi[(ch - 0x80) as usize]
        } else {
            ch
        };
        frame.eax = (frame.eax & !0xFF) | u32::from(out);
        return 1;
    }
    if vec == 0xFB {
        // Periodic timer-tick IPX poll (`rm_vm86_int08` when IPX is active).
        ipx::timer_poll();
        if ipx::stage_next_esr(frame.flags as u32) {
            return ROM_IPX_ESR_IRET_OFF as u32;
        }
        return 0;
    }
    if vec == 0xFC || vec == 0x7A {
        // IPX API (`0xFC` = CALL FAR [driver], `0x7A` = INT 7Ah).
        let mut eax = frame.eax;
        let mut ebx = frame.ebx;
        let mut ecx = frame.ecx;
        let mut edx = frame.edx;
        let mut esi = frame.esi;
        let mut edi = frame.edi;
        ipx::api(&mut eax, &mut ebx, &mut ecx, &mut edx, &mut esi, &mut edi, frame.es);
        frame.eax = eax;
        frame.ebx = ebx;
        frame.ecx = ecx;
        frame.edx = edx;
        frame.esi = esi;
        frame.edi = edi;
        let is_far = vec == 0xFC;
        // CALL FAR does not push FLAGS onto the stack (frame.flags is caller stack data).
        let esr_flags = if is_far { 0x0200 } else { frame.flags as u32 };
        if ipx::stage_next_esr(esr_flags) {
            return if is_far { ROM_IPX_ESR_RETF_OFF as u32 } else { ROM_IPX_ESR_IRET_OFF as u32 };
        }
        return if is_far { 1 } else { 0 };
    }
    if vec == 0xFD {
        return dos_dpmi_enter(frame, rm_ss, rm_sp);
    }
    if vec == 0xFE {
        // XMS 3.0 FAR CALL entry (`ROM_VM86_XMS_OFF`). Return `1` -> `retf`.
        let mut eax = frame.eax;
        let mut ebx = frame.ebx;
        let mut ecx = frame.ecx;
        let mut edx = frame.edx;
        let mut esi = frame.esi;
        extmem::handle_xms(&mut eax, &mut ebx, &mut ecx, &mut edx, &mut esi, frame.ds);
        frame.eax = eax;
        frame.ebx = ebx;
        frame.ecx = ecx;
        frame.edx = edx;
        frame.esi = esi;
        return 1;
    }
    if vec == 0x20 {
        let caller = vm86_exec_caller(frame, rm_ss, rm_sp);
        loader::exec_terminate(0, None, &caller);
        return 0;
    }
    if vec == 0x27 {
        let keep = (frame.edx as u16).div_ceil(16).max(0x10);
        let status = 0x0300 | (frame.eax & 0xFF) as u16;
        let caller = vm86_exec_caller(frame, rm_ss, rm_sp);
        loader::exec_terminate(status, Some(keep), &caller);
        return 0;
    }
    if vec == 0x21 {
        // Save the caller's SS:SP (pointing at the INT 21h IRET frame) in
        // PSP[0x2E], matching DOS and kernel `rm_vector_dispatch` so a child
        // PSP created via AH=55h can return through its parent's saved frame.
        let psp_seg = dos_data().current_psp;
        if psp_seg != 0 {
            let psp_base = (psp_seg as u32) << 4;
            if unsafe { flat_read_u16(psp_base) } == 0x20CD {
                let caller_sp = rm_sp as u16;
                let saved = ((rm_ss & 0xFFFF) << 16) | (caller_sp as u32);
                unsafe { flat_write_u32(psp_base + 0x2E, saved) };
            }
        }
        let ah = ((frame.eax >> 8) & 0xFF) as u8;
        let al = (frame.eax & 0xFF) as u8;
        if matches!(ah, 0x00 | 0x4C | 0x31) {
            let status = match ah {
                0x00 => 0,
                0x31 => 0x0300 | u16::from(al),
                _ => u16::from(al),
            };
            let resident = (ah == 0x31).then_some(frame.edx as u16);
            let caller = vm86_exec_caller(frame, rm_ss, rm_sp);
            loader::exec_terminate(status, resident, &caller);
            return 0;
        }
        if ah == 0x4B && (al == 0x00 || al == 0x01) {
            let caller = vm86_exec_caller(frame, rm_ss, rm_sp);
            return match loader::exec_int21_4b(al, frame.ds, frame.edx, frame.es, frame.ebx, &caller) {
                loader::ExecResult::Ok => {
                    frame.flags &= !1;
                    0
                }
                loader::ExecResult::Err(code) => {
                    frame.eax = (frame.eax & !0xFFFF) | u32::from(code);
                    dos_data().last_error = code;
                    frame.flags |= 1;
                    0
                }
            };
        }
        if matches!(ah, 0x01 | 0x07 | 0x08 | 0x0A) {
            return u32::from(dos_abi::ROM_DOS_INT21_CONIN_OFF);
        }
    }
    let mut eax = frame.eax;
    let mut ebx = frame.ebx;
    let mut ecx = frame.ecx;
    let mut edx = frame.edx;
    let mut esi = frame.esi;
    let mut edi = frame.edi;
    let mut ebp = frame.ebp;
    let mut ds = frame.ds;
    let mut es = frame.es;
    let mut flags = frame.flags as u32;
    let handled = match vec {
        0x10 => video::handle_int10(
            true, false, &mut eax, &mut ebx, &mut ecx, &mut edx, &mut edi, &mut ebp, &mut es,
        ),
        0x21 => handle_dos_int21(
            true, false, &mut eax, &mut ebx, &mut ecx, &mut edx, &mut esi, &mut edi,
            &mut ds, &mut es, &mut flags,
        ),
        0x29 => {
            let ch = (eax & 0xFF) as u8;
            if !video::teletype_emulated(ch, 0x07) {
                let _ = os_syscall3(SYS_WRITE, 1, &ch as *const u8 as u32, 1);
            }
            true
        }
        0x2F => handle_int2f(
            true, false, &mut eax, &mut ebx, &mut ecx, &mut edx, &mut esi, &mut edi,
            &mut es, &mut flags,
        ),
        0x67 => {
            extmem::handle_ems(&mut eax, &mut ebx, &mut ecx, &mut edx, &mut esi, &mut edi, ds, es);
            true
        }
        _ => false,
    };
    if handled {
        frame.eax = eax;
        frame.ebx = ebx;
        frame.ecx = ecx;
        frame.edx = edx;
        frame.esi = esi;
        frame.edi = edi;
        frame.ebp = ebp;
        frame.ds = ds;
        frame.es = es;
        frame.flags = flags as u16;
        0
    } else {
        (ROM_VEC_OFF + vec as u16) as u32
    }
}

#[repr(C)]
pub(crate) struct VbePmFrame {
    pub gs: u32,
    pub fs: u32,
    pub es: u32,
    pub ds: u32,
    pub edi: u32,
    pub esi: u32,
    pub ebp: u32,
    pub _esp: u32,
    pub ebx: u32,
    pub edx: u32,
    pub ecx: u32,
    pub eax: u32,
}
const _: () = assert!(core::mem::size_of::<VbePmFrame>() == 48);

/// Fixed offset `0xBF00_0E00`: Rust target for `BIOS.ROM`'s `pm_vbe_entry` trampoline.
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.vbe_pm_rust")]
extern "C" fn vbe_pm_rust(frame: &mut VbePmFrame) {
    let mut es = frame.es as u16;
    let _ = video::handle_vbe(
        false,
        true,
        &mut frame.eax,
        &mut frame.ebx,
        &mut frame.ecx,
        &mut frame.edx,
        &mut frame.edi,
        &mut es,
    );
    frame.es = u32::from(es);
}

#[unsafe(no_mangle)]
extern "C" fn dpmi_dispatch(
    frame: &mut TrapFrame,
    client_ss: u32,
    raw_esp: u32,
    masked_sp: u32,
) -> u32 {
    let vec = (frame.vector & 0xFF) as u8;
    if vec == 0x31 {
        return dpmi_int31(frame, client_ss as u16, raw_esp);
    }
    let win16 = dos_data().win16_mode != 0;
    if vec == 0x21 {
        let sel = unsafe { flat_read_u16(crate::irq::pm_vectors_addr() + 0x21 * 8 + 4) };
        if win16 || sel == USER_INT_SEL {
            let use32 = !win16 && unsafe { flat_read_u8(DPMI_CLIENT_USE32) } != 0;
            let ah = ((frame.eax >> 8) & 0xFF) as u8;
            let al = (frame.eax & 0xFF) as u8;
            if matches!(ah, 0x00 | 0x4C | 0x31) {
                let status = match ah {
                    0x00 => 0,
                    0x31 => 0x0300 | u16::from(al),
                    _ => u16::from(al),
                };
                let resident = (ah == 0x31).then_some(frame.edx as u16);
                let caller = pm_exec_caller(frame, client_ss as u16, raw_esp, use32);
                loader::exec_terminate(status, resident, &caller);
                return 0;
            }
            if ah == 0x4B && (al == 0x00 || al == 0x01) {
                let caller = pm_exec_caller(frame, client_ss as u16, raw_esp, use32);
                return match loader::exec_int21_4b(al, frame.ds, frame.edx, frame.es, frame.ebx, &caller) {
                    loader::ExecResult::Ok => {
                        frame.eflags &= !EFLAGS_CF;
                        0
                    }
                    loader::ExecResult::Err(code) => {
                        frame.eax = (frame.eax & !0xFFFF) | u32::from(code);
                        dos_data().last_error = code;
                        frame.eflags |= EFLAGS_CF;
                        0
                    }
                };
            }
            let mut ds = frame.ds;
            let mut es = frame.es;
            if handle_dos_int21(
                false, use32, &mut frame.eax, &mut frame.ebx, &mut frame.ecx, &mut frame.edx,
                &mut frame.esi, &mut frame.edi, &mut ds, &mut es, &mut frame.eflags,
            ) {
                frame.ds = ds;
                frame.es = es;
                return 0;
            }
            return 2;
        }
        return prepare_rm_reflect(
            frame.eax, frame.ebx, frame.ecx, frame.edx, frame.esi, frame.edi, frame.ebp,
            frame.eflags as u16, client_ss as u16, raw_esp, masked_sp, vec, 1,
        );
    }
    if vec == 0x10 && (win16 || is_rm_unhooked(0x10)) {
        let use32 = !win16 && unsafe { flat_read_u8(DPMI_CLIENT_USE32) } != 0;
        let mut es = frame.es;
        if video::handle_int10(
            false, use32, &mut frame.eax, &mut frame.ebx, &mut frame.ecx, &mut frame.edx,
            &mut frame.edi, &mut frame.ebp, &mut es,
        ) {
            frame.es = es;
            return 0;
        }
        return 2;
    }
    if vec == 0x33 {
        let use32 = !win16 && unsafe { flat_read_u8(DPMI_CLIENT_USE32) } != 0;
        handle_int33(
            false, use32, &mut frame.eax, &mut frame.ebx, &mut frame.ecx, &mut frame.edx, frame.es,
        );
        return 0;
    }
    if vec == 0x2F && (win16 || is_rm_unhooked(0x2F)) {
        let use32 = !win16 && unsafe { flat_read_u8(DPMI_CLIENT_USE32) } != 0;
        let mut es = frame.es;
        if handle_int2f(
            false, use32, &mut frame.eax, &mut frame.ebx, &mut frame.ecx, &mut frame.edx,
            &mut frame.esi, &mut frame.edi, &mut es, &mut frame.eflags,
        ) {
            frame.es = es;
            return 0;
        }
        if win16 {
            return 2;
        }
    }
    if handle_bios_vec(vec, &mut frame.eax, &mut frame.ecx, &mut frame.edx, &mut frame.eflags) {
        0
    } else {
        prepare_rm_reflect(
            frame.eax, frame.ebx, frame.ecx, frame.edx, frame.esi, frame.edi, frame.ebp,
            frame.eflags as u16, client_ss as u16, raw_esp, masked_sp, vec, 1,
        )
    }
}

#[unsafe(no_mangle)]
extern "C" fn dpmi_chain_dispatch(
    frame_ptr: *mut TrapFrame,
    client_ss: u32,
    raw_esp: u32,
    masked_sp: u32,
) -> u32 {
    let use32 = unsafe { flat_read_u8(DPMI_CLIENT_USE32) } != 0;
    if use32 {
        let frame = unsafe { &mut *frame_ptr };
        let vec = (frame.vector & 0xFF) as u8;
        if vec == 0x21 {
            let ah = ((frame.eax >> 8) & 0xFF) as u8;
            let al = (frame.eax & 0xFF) as u8;
            if matches!(ah, 0x00 | 0x4C | 0x31) {
                let status = match ah {
                    0x00 => 0,
                    0x31 => 0x0300 | u16::from(al),
                    _ => u16::from(al),
                };
                let resident = (ah == 0x31).then_some(frame.edx as u16);
                let caller = pm_exec_caller(frame, client_ss as u16, raw_esp, true);
                loader::exec_terminate(status, resident, &caller);
                return 0;
            }
            if ah == 0x4B && (al == 0x00 || al == 0x01) {
                let caller = pm_exec_caller(frame, client_ss as u16, raw_esp, true);
                return match loader::exec_int21_4b(al, frame.ds, frame.edx, frame.es, frame.ebx, &caller) {
                    loader::ExecResult::Ok => {
                        frame.eflags &= !EFLAGS_CF;
                        0
                    }
                    loader::ExecResult::Err(code) => {
                        frame.eax = (frame.eax & !0xFFFF) | u32::from(code);
                        dos_data().last_error = code;
                        frame.eflags |= EFLAGS_CF;
                        0
                    }
                };
            }
            let mut ds = frame.ds;
            let mut es = frame.es;
            if handle_dos_int21(
                false, true, &mut frame.eax, &mut frame.ebx, &mut frame.ecx, &mut frame.edx,
                &mut frame.esi, &mut frame.edi, &mut ds, &mut es, &mut frame.eflags,
            ) {
                frame.ds = ds;
                frame.es = es;
                return 0;
            }
            return 2;
        }
        if handle_bios_vec(vec, &mut frame.eax, &mut frame.ecx, &mut frame.edx, &mut frame.eflags) {
            0
        } else {
            prepare_rm_reflect(
                frame.eax, frame.ebx, frame.ecx, frame.edx, frame.esi, frame.edi, frame.ebp,
                frame.eflags as u16, client_ss as u16, raw_esp, masked_sp, vec, 1,
            )
        }
    } else {
        let frame = unsafe { &mut *(frame_ptr as *mut TrapFrame16) };
        let vec = (frame.vector & 0xFF) as u8;
        let mut eax = frame.eax;
        let mut ebx = frame.ebx;
        let mut ecx = frame.ecx;
        let mut edx = frame.edx;
        let mut esi = frame.esi;
        let mut edi = frame.edi;
        let mut ds = frame.ds;
        let mut es = frame.es;
        let mut flags = frame.flags as u32;
        if vec == 0x21 {
            let ah = ((eax >> 8) & 0xFF) as u8;
            let al = (eax & 0xFF) as u8;
            if matches!(ah, 0x00 | 0x4C | 0x31) {
                let status = match ah {
                    0x00 => 0,
                    0x31 => 0x0300 | u16::from(al),
                    _ => u16::from(al),
                };
                let resident = (ah == 0x31).then_some(edx as u16);
                let caller = pm16_chain_exec_caller(frame, client_ss as u16, raw_esp);
                loader::exec_terminate(status, resident, &caller);
                return 1;
            }
            if ah == 0x4B && (al == 0x00 || al == 0x01) {
                let caller = pm16_chain_exec_caller(frame, client_ss as u16, raw_esp);
                return match loader::exec_int21_4b(al, ds, edx, es, ebx, &caller) {
                    loader::ExecResult::Ok => {
                        frame.flags &= !1;
                        1
                    }
                    loader::ExecResult::Err(code) => {
                        frame.eax = (frame.eax & !0xFFFF) | u32::from(code);
                        dos_data().last_error = code;
                        frame.flags |= 1;
                        1
                    }
                };
            }
            if handle_dos_int21(
                false, false, &mut eax, &mut ebx, &mut ecx, &mut edx, &mut esi, &mut edi,
                &mut ds, &mut es, &mut flags,
            ) {
                frame.eax = eax;
                frame.ebx = ebx;
                frame.ecx = ecx;
                frame.edx = edx;
                frame.esi = esi;
                frame.edi = edi;
                frame.ds = ds;
                frame.es = es;
                frame.flags = flags as u16;
                return 1;
            }
            return 2;
        }
        if handle_bios_vec(vec, &mut eax, &mut ecx, &mut edx, &mut flags) {
            frame.eax = eax;
            frame.ecx = ecx;
            frame.edx = edx;
            frame.flags = flags as u16;
            1
        } else {
            prepare_rm_reflect(
                eax, ebx, ecx, edx, esi, edi, frame.ebp,
                flags as u16, client_ss as u16, raw_esp, masked_sp, vec, 2,
            )
        }
    }
}

#[unsafe(no_mangle)]
extern "C" fn dpmi_rm_call_finish(frame_sp: u32, dll_frame: u32) -> u64 {
    let fp = frame_sp & 0xFFFF;
    let finish_mode = unsafe { flat_read_u8(fp + 0x39) };
    let saved_pm_ss = unsafe { flat_read_u16(fp + 0x40) };
    let old_rm_sp = unsafe { flat_read_u16(fp + 0x42) };
    let saved_pm_esp = unsafe { flat_read_u32(fp + 0x44) };
    let prev_active = unsafe { flat_read_u16(fp + 0x48) };
    let masked_sp = unsafe { flat_read_u32(dll_frame + 64) };
    unsafe {
        if finish_mode == 0 {
            let client_es = flat_read_u16(fp + 0x3A);
            let client_edi = flat_read_u32(fp + 0x3C);
            copy_flat_to_sel(fp, client_es, client_edi, 50);
        } else {
            // Update RM output GPRs + flags in the saved flat TrapFrame before
            // restoring it onto the client stack.
            core::ptr::copy_nonoverlapping(fp as *const u8, (dll_frame + 8) as *mut u8, 12);
            core::ptr::copy_nonoverlapping((fp + 0x10) as *const u8, (dll_frame + 24) as *mut u8, 16);
            let fl_off = if finish_mode == 2 { 48u32 } else { 52u32 };
            let rm_fl = flat_read_u16(fp + 0x20);
            let old_fl = flat_read_u16(dll_frame + fl_off);
            flat_write_u16(dll_frame + fl_off, (old_fl & !0x0CD5) | (rm_fl & 0x0CD5));
        }
        // Restore the pristine 56-byte TrapFrame onto the client stack (in case
        // the real-mode call used the client's own stack and overwrote below SP).
        copy_flat_to_sel(dll_frame, saved_pm_ss, masked_sp, 56);
        dos_data().sp = dll_frame + 68;
        flat_write_u16(DPMI_RM_SP, old_rm_sp);
        flat_write_u16(DPMI_ACTIVE_FRAME, prev_active);
    }
    (saved_pm_esp as u64) | ((saved_pm_ss as u64) << 32) | ((finish_mode as u64) << 48)
}

#[allow(clippy::too_many_arguments)]
fn prepare_rm_reflect(
    eax: u32,
    ebx: u32,
    ecx: u32,
    edx: u32,
    esi: u32,
    edi: u32,
    ebp: u32,
    caller_flags: u16,
    saved_pm_ss: u16,
    raw_esp: u32,
    masked_sp: u32,
    vec: u8,
    finish_mode: u8,
) -> u32 {
    let old_rm_sp = unsafe { flat_read_u16(DPMI_RM_SP) };
    let fp = (old_rm_sp.wrapping_sub(76)) as u32;
    let old_active = unsafe { flat_read_u16(DPMI_ACTIVE_FRAME) };
    let next_rm_sp = (fp as u16).wrapping_sub(RM_CALL_NEST_RESERVE);

    unsafe {
        flat_write_u32(fp + 0x00, edi);
        flat_write_u32(fp + 0x04, esi);
        flat_write_u32(fp + 0x08, ebp);
        flat_write_u32(fp + 0x0C, 0);
        flat_write_u32(fp + 0x10, ebx);
        flat_write_u32(fp + 0x14, edx);
        flat_write_u32(fp + 0x18, ecx);
        flat_write_u32(fp + 0x1C, eax);
        flat_write_u16(fp + 0x20, caller_flags);
        flat_write_u16(fp + 0x22, 0); // es
        flat_write_u16(fp + 0x24, 0); // ds
        flat_write_u16(fp + 0x26, 0); // fs
        flat_write_u16(fp + 0x28, 0); // gs
        flat_write_u16(fp + 0x2E, 0); // sp (0 = use dpmi_rm_stack)
        flat_write_u16(fp + 0x30, 0); // ss (0 = use dpmi_rm_stack)

        let ivt = flat_read_u32((vec as u32) * 4);
        let target_ip = (ivt & 0xFFFF) as u16;
        let target_cs = ((ivt >> 16) & 0xFFFF) as u16;

        flat_write_u16(fp + 0x32, target_ip);
        flat_write_u16(fp + 0x34, target_cs);
        flat_write_u16(fp + 0x36, caller_flags & !0x0300);
        flat_write_u8(fp + 0x38, 0); // IRET frame
        flat_write_u8(fp + 0x39, finish_mode);
        flat_write_u16(fp + 0x3A, 0);
        flat_write_u32(fp + 0x3C, masked_sp);
        flat_write_u16(fp + 0x40, saved_pm_ss);
        flat_write_u16(fp + 0x42, old_rm_sp);
        flat_write_u32(fp + 0x44, raw_esp);
        flat_write_u16(fp + 0x48, old_active);

        flat_write_u16(DPMI_RM_SP, next_rm_sp);
        flat_write_u16(DPMI_ACTIVE_FRAME, fp as u16);
    }

    3
}

fn prepare_rm_call(frame: &mut TrapFrame, saved_pm_ss: u16, raw_esp: u32, ax: u16) -> u32 {
    let use32 = unsafe { flat_read_u8(DPMI_CLIENT_USE32) } != 0;
    let client_es = frame.es;
    let client_edi = if use32 { frame.edi } else { frame.edi & 0xFFFF };
    let old_rm_sp = unsafe { flat_read_u16(DPMI_RM_SP) };
    let fp = (old_rm_sp.wrapping_sub(76)) as u32;
    let old_active = unsafe { flat_read_u16(DPMI_ACTIVE_FRAME) };
    let next_rm_sp = (fp as u16).wrapping_sub(RM_CALL_NEST_RESERVE);

    unsafe {
        copy_sel_to_flat(client_es, client_edi, fp, 50);
        let rm_flags = flat_read_u16(fp + 0x20);
        let (target_ip, target_cs) = if ax == 0x0300 {
            let v = frame.ebx & 0xFF;
            let ivt = flat_read_u32(v * 4);
            ((ivt & 0xFFFF) as u16, ((ivt >> 16) & 0xFFFF) as u16)
        } else {
            (flat_read_u16(fp + 0x2A), flat_read_u16(fp + 0x2C))
        };
        let is_far_call = u8::from(ax == 0x0301);
        let entry_flags = if ax == 0x0301 { rm_flags } else { rm_flags & !0x0300 };

        flat_write_u16(fp + 0x32, target_ip);
        flat_write_u16(fp + 0x34, target_cs);
        flat_write_u16(fp + 0x36, entry_flags);
        flat_write_u8(fp + 0x38, is_far_call);
        flat_write_u8(fp + 0x39, 0); // finish_mode = 0 (0300h/0301h/0302h)
        flat_write_u16(fp + 0x3A, client_es);
        flat_write_u32(fp + 0x3C, client_edi);
        flat_write_u16(fp + 0x40, saved_pm_ss);
        flat_write_u16(fp + 0x42, old_rm_sp);
        flat_write_u32(fp + 0x44, raw_esp);
        flat_write_u16(fp + 0x48, old_active);

        flat_write_u16(DPMI_RM_SP, next_rm_sp);
        flat_write_u16(DPMI_ACTIVE_FRAME, fp as u16);
    }

    frame.eflags &= !EFLAGS_CF;
    3
}

#[inline]
fn idx_to_sel(idx: u32) -> u16 {
    ((idx as u16) << 3) | 7
}

#[inline]
fn desc_base(desc: u64) -> u32 {
    let b0 = ((desc >> 16) & 0xFFFF) as u32;
    let b1 = ((desc >> 32) & 0xFF) as u32;
    let b2 = ((desc >> 56) & 0xFF) as u32;
    b0 | (b1 << 16) | (b2 << 24)
}

#[inline]
fn desc_limit(desc: u64) -> u32 {
    let l0 = (desc & 0xFFFF) as u32;
    let l1 = ((desc >> 48) & 0x0F) as u32;
    let raw = l0 | (l1 << 16);
    if desc & (1 << 55) != 0 { (raw << 12) | 0xFFF } else { raw }
}

#[inline]
fn set_desc_base(desc: &mut u64, base: u32) {
    *desc &= !0xFF00_00FF_FFFF_0000;
    *desc |= ((base & 0xFFFF) as u64) << 16;
    *desc |= (((base >> 16) & 0xFF) as u64) << 32;
    *desc |= (((base >> 24) & 0xFF) as u64) << 56;
}

#[inline]
fn set_desc_limit(desc: &mut u64, limit: u32) {
    let (lim, g) = if limit > 0xFFFFF { (limit >> 12, true) } else { (limit, false) };
    *desc &= !0x000F_0000_0000_FFFF;
    *desc &= !(1u64 << 55);
    *desc |= (lim & 0xFFFF) as u64;
    *desc |= (((lim >> 16) & 0x0F) as u64) << 48;
    if g {
        *desc |= 1u64 << 55;
    }
}

#[inline]
fn make_data_desc_ex(base: u32, limit: u32, db: bool) -> u64 {
    let (lim, g) = if limit > 0xFFFFF { (limit >> 12, 1u64) } else { (limit, 0u64) };
    let mut d: u64 = (lim & 0xFFFF) as u64;
    d |= ((base & 0xFFFF) as u64) << 16;
    d |= (((base >> 16) & 0xFF) as u64) << 32;
    d |= 0xF2u64 << 40;
    let byte6 = (((lim >> 16) & 0x0F) as u64) | (g << 7) | ((db as u64) << 6);
    d |= byte6 << 48;
    d |= (((base >> 24) & 0xFF) as u64) << 56;
    d
}

#[inline]
fn ldt_shadow_sanitize(mut d: u64) -> u64 {
    d |= 1u64 << 44; // S=1 (code/data)
    d |= 3u64 << 45; // DPL=3 (ring 3)
    d
}

#[inline]
fn ldt_shadow_get(idx: u32) -> Option<Option<u64>> {
    if idx >= 8192 || dos_data().win16_mode != 0 {
        return None;
    }
    let word = (idx >> 5) as usize;
    let bit = 1u32 << (idx & 31);
    if (dos_data().ldt_valid[word] & bit) == 0 {
        return None;
    }
    let alloc = unsafe { (*core::ptr::addr_of!(LDT_ALLOC))[word] };
    if (alloc & bit) == 0 {
        return Some(None);
    }
    Some(Some(unsafe { (*core::ptr::addr_of!(LDT_SHADOW))[idx as usize] }))
}

#[inline]
fn ldt_shadow_set(idx: u32, desc: Option<u64>) {
    if idx >= 8192 {
        return;
    }
    let word = (idx >> 5) as usize;
    let bit = 1u32 << (idx & 31);
    dos_data().ldt_valid[word] |= bit;
    unsafe {
        let alloc = &mut (*core::ptr::addr_of_mut!(LDT_ALLOC))[word];
        let shadow = &mut (*core::ptr::addr_of_mut!(LDT_SHADOW))[idx as usize];
        match desc {
            Some(d) => {
                *alloc |= bit;
                *shadow = d;
            }
            None => {
                *alloc &= !bit;
                *shadow = 0;
            }
        }
    }
}

fn ldt_read_idx(idx: u32) -> Option<u64> {
    if let Some(cached) = ldt_shadow_get(idx) {
        return cached;
    }
    let mut desc = 0u64;
    let rc = os_syscall3(SYS_MODIFY_LDT, 0, idx, &mut desc as *mut u64 as u32);
    let res = if rc == 1 { Some(desc) } else { None };
    if rc >= 0 && dos_data().win16_mode == 0 {
        ldt_shadow_set(idx, res);
    }
    res
}

pub(crate) fn ldt_read_sel(sel: u16) -> Option<u64> {
    if sel & 4 == 0 {
        return None;
    }
    ldt_read_idx((sel >> 3) as u32)
}

fn ldt_write_idx(idx: u32, desc: u64) -> bool {
    let target = if desc == 0 { None } else { Some(ldt_shadow_sanitize(desc)) };
    if let Some(cached) = ldt_shadow_get(idx) {
        if cached == target && idx >= 16 {
            return true;
        }
    }
    let ok = os_syscall3(SYS_MODIFY_LDT, 1, idx, &desc as *const u64 as u32) == 0;
    if ok && dos_data().win16_mode == 0 {
        ldt_shadow_set(idx, target);
    }
    ok
}

fn ldt_alloc_range(count: u32, init_desc: u64) -> Option<u32> {
    let rc = os_syscall3(SYS_MODIFY_LDT, 2, count, &init_desc as *const u64 as u32);
    if rc >= 0 {
        let base_idx = rc as u32;
        if dos_data().win16_mode == 0 {
            let sd = ldt_shadow_sanitize(init_desc);
            for k in 0..count {
                ldt_shadow_set(base_idx + k, Some(sd));
            }
        }
        Some(base_idx)
    } else {
        None
    }
}

fn ldt_find_or_alloc_alias(base: u32) -> Option<u32> {
    let rc = os_syscall3(SYS_MODIFY_LDT, 3, base, 0xFFFF);
    if rc >= 0 {
        let idx = rc as u32;
        if dos_data().win16_mode == 0 {
            ldt_shadow_set(idx, Some(make_data_desc_ex(base, 0xFFFF, false)));
        }
        Some(idx)
    } else {
        None
    }
}

fn scrub_freed_sel(frame: &mut TrapFrame, sel: u16) {
    if frame.ds == sel { frame.ds = 0; }
    if frame.es == sel { frame.es = 0; }
    if frame.fs == sel { frame.fs = 0; }
    if frame.gs == sel { frame.gs = 0; }
}

/// Flat 32-bit `INT 31h` DPMI dispatcher (normal `match` with full `.rodata` support!).
fn dpmi_int31(frame: &mut TrapFrame, client_ss: u16, raw_esp: u32) -> u32 {
    let ax = (frame.eax & 0xFFFF) as u16;
    match ax {
        0x0000 => {
            let count = frame.ecx & 0xFFFF;
            let use32 = unsafe { flat_read_u8(DPMI_CLIENT_USE32) } != 0;
            let init = make_data_desc_ex(0, 0, use32);
            if count > 0 {
                if let Some(idx) = ldt_alloc_range(count, init) {
                    frame.eax = (frame.eax & !0xFFFF) | idx_to_sel(idx) as u32;
                    frame.eflags &= !EFLAGS_CF;
                    return 0;
                }
            }
            frame.eflags |= EFLAGS_CF;
            0
        }
        0x0001 => {
            let sel = (frame.ebx & 0xFFFF) as u16;
            let idx = (sel >> 3) as u32;
            if (sel & 4) != 0 && idx >= 16 && ldt_read_idx(idx).is_some() {
                let _ = ldt_write_idx(idx, 0);
                scrub_freed_sel(frame, sel);
            }
            frame.eflags &= !EFLAGS_CF;
            0
        }
        0x0002 => {
            let seg = frame.ebx & 0xFFFF;
            if let Some(idx) = ldt_find_or_alloc_alias(seg << 4) {
                frame.eax = (frame.eax & !0xFFFF) | idx_to_sel(idx) as u32;
                frame.eflags &= !EFLAGS_CF;
            } else {
                frame.eflags |= EFLAGS_CF;
            }
            0
        }
        0x0003 => {
            frame.eax = (frame.eax & !0xFFFF) | 8;
            frame.eflags &= !EFLAGS_CF;
            0
        }
        0x0006 => {
            let sel = (frame.ebx & 0xFFFF) as u16;
            if let Some(desc) = ldt_read_sel(sel) {
                let base = desc_base(desc);
                frame.ecx = (frame.ecx & !0xFFFF) | ((base >> 16) & 0xFFFF);
                frame.edx = (frame.edx & !0xFFFF) | (base & 0xFFFF);
                frame.eflags &= !EFLAGS_CF;
            } else {
                frame.eflags |= EFLAGS_CF;
            }
            0
        }
        0x0007 => {
            let sel = (frame.ebx & 0xFFFF) as u16;
            if let Some(mut desc) = ldt_read_sel(sel) {
                let mut base = ((frame.ecx & 0xFFFF) << 16) | (frame.edx & 0xFFFF);
                let use32 = unsafe { flat_read_u8(DPMI_CLIENT_USE32) } != 0;
                if !use32 && (base & 0xF) == 0 {
                    if let Some(psp_desc) = ldt_read_idx(18) {
                        let psp_base = desc_base(psp_desc);
                        let env_sel = unsafe { flat_read_u16(psp_base + 0x2C) };
                        if env_sel != 0 && ((env_sel as u32) << 4) == base {
                            if let Some(env_desc) = ldt_read_sel(env_sel) {
                                let env_base = desc_base(env_desc);
                                if env_base != base {
                                    base = env_base;
                                }
                            }
                        }
                    }
                }
                set_desc_base(&mut desc, base);
                let _ = ldt_write_idx((sel >> 3) as u32, desc);
                frame.eflags &= !EFLAGS_CF;
            } else {
                frame.eflags |= EFLAGS_CF;
            }
            0
        }
        0x0008 => {
            let sel = (frame.ebx & 0xFFFF) as u16;
            if let Some(mut desc) = ldt_read_sel(sel) {
                let limit = ((frame.ecx & 0xFFFF) << 16) | (frame.edx & 0xFFFF);
                set_desc_limit(&mut desc, limit);
                let _ = ldt_write_idx((sel >> 3) as u32, desc);
                frame.eflags &= !EFLAGS_CF;
            } else {
                frame.eflags |= EFLAGS_CF;
            }
            0
        }
        0x0009 => {
            let sel = (frame.ebx & 0xFFFF) as u16;
            if let Some(mut desc) = ldt_read_sel(sel) {
                let cl = (frame.ecx & 0xFF) as u8;
                let ch = ((frame.ecx >> 8) & 0xFF) as u8;
                desc &= !0x00F0_FF00_0000_0000;
                desc |= ((0x10 | (cl & !0x60) | 0x60) as u64) << 40;
                desc |= ((ch & 0xD0) as u64) << 48;
                let _ = ldt_write_idx((sel >> 3) as u32, desc);
                frame.eflags &= !EFLAGS_CF;
            } else {
                frame.eflags |= EFLAGS_CF;
            }
            0
        }
        0x000A => {
            let sel = (frame.ebx & 0xFFFF) as u16;
            if let Some(mut desc) = ldt_read_sel(sel) {
                desc &= !(1u64 << 43); // clear execute
                desc |= 1u64 << 41;    // set writable
                if let Some(new_idx) = ldt_alloc_range(1, desc) {
                    frame.eax = (frame.eax & !0xFFFF) | idx_to_sel(new_idx) as u32;
                    frame.eflags &= !EFLAGS_CF;
                    return 0;
                }
            }
            frame.eflags |= EFLAGS_CF;
            0
        }
        0x000B => {
            let sel = (frame.ebx & 0xFFFF) as u16;
            if let Some(desc) = ldt_read_sel(sel) {
                let use32 = unsafe { flat_read_u8(DPMI_CLIENT_USE32) } != 0;
                let off = if use32 { frame.edi } else { frame.edi & 0xFFFF };
                let bytes = desc.to_le_bytes();
                unsafe { copy_flat_to_sel(bytes.as_ptr() as u32, frame.es, off, 8) };
                frame.eflags &= !EFLAGS_CF;
            } else {
                frame.eflags |= EFLAGS_CF;
            }
            0
        }
        0x000C => {
            let sel = (frame.ebx & 0xFFFF) as u16;
            if ldt_read_sel(sel).is_some() {
                let use32 = unsafe { flat_read_u8(DPMI_CLIENT_USE32) } != 0;
                let off = if use32 { frame.edi } else { frame.edi & 0xFFFF };
                let mut bytes = [0u8; 8];
                unsafe { copy_sel_to_flat(frame.es, off, bytes.as_mut_ptr() as u32, 8) };
                let desc = u64::from_le_bytes(bytes);
                let _ = ldt_write_idx((sel >> 3) as u32, desc);
                frame.eflags &= !EFLAGS_CF;
            } else {
                frame.eflags |= EFLAGS_CF;
            }
            0
        }
        0x0100 => {
            let paras = (frame.ebx & 0xFFFF) as u16;
            let lol = dos_data().lol;
            let head = unsafe { flat_read_u16(lol.wrapping_sub(2)) };
            let owner = dos_data().current_psp;
            let strategy = dos_data().alloc_strategy;
            let mut mem = FlatMcbMem;
            match dos_abi::mcb::alloc(&mut mem, head, owner, paras, strategy) {
                Ok(seg) => {
                    let base = (seg as u32) * 16;
                    let limit = (paras as u32).saturating_mul(16).saturating_sub(1);
                    let desc = make_data_desc_ex(base, limit, true);
                    if let Some(idx) = ldt_alloc_range(1, desc) {
                        frame.eax = (frame.eax & !0xFFFF) | seg as u32;
                        frame.edx = (frame.edx & !0xFFFF) | idx_to_sel(idx) as u32;
                        frame.eflags &= !EFLAGS_CF;
                    } else {
                        let _ = dos_abi::mcb::free(&mut mem, head, seg);
                        frame.eax = (frame.eax & !0xFFFF) | 8;
                        frame.eflags |= EFLAGS_CF;
                    }
                }
                Err(max) => {
                    frame.eax = (frame.eax & !0xFFFF) | 8;
                    frame.ebx = (frame.ebx & !0xFFFF) | max as u32;
                    frame.eflags |= EFLAGS_CF;
                }
            }
            0
        }
        0x0101 => {
            let sel = (frame.edx & 0xFFFF) as u16;
            let idx = (sel >> 3) as u32;
            let lol = dos_data().lol;
            let head = unsafe { flat_read_u16(lol.wrapping_sub(2)) };
            let mut mem = FlatMcbMem;
            if let Some(desc) = ldt_read_idx(idx) {
                let seg = (desc_base(desc) >> 4) as u16;
                match dos_abi::mcb::free(&mut mem, head, seg) {
                    Ok(()) => {
                        let _ = ldt_write_idx(idx, 0);
                        scrub_freed_sel(frame, sel);
                        frame.eflags &= !EFLAGS_CF;
                    }
                    Err(err) => {
                        frame.eax = (frame.eax & !0xFFFF) | err as u32;
                        frame.eflags |= EFLAGS_CF;
                    }
                }
            } else {
                frame.eax = (frame.eax & !0xFFFF) | 9;
                frame.eflags |= EFLAGS_CF;
            }
            0
        }
        0x0102 => {
            let paras = (frame.ebx & 0xFFFF) as u16;
            let sel = (frame.edx & 0xFFFF) as u16;
            let idx = (sel >> 3) as u32;
            let lol = dos_data().lol;
            let head = unsafe { flat_read_u16(lol.wrapping_sub(2)) };
            let mut mem = FlatMcbMem;
            if let Some(desc) = ldt_read_idx(idx) {
                let base = desc_base(desc);
                let seg = (base >> 4) as u16;
                match dos_abi::mcb::resize(&mut mem, head, seg, paras) {
                    Ok(()) => {
                        let limit = (paras as u32).saturating_mul(16).saturating_sub(1);
                        let new_desc = make_data_desc_ex(base, limit, true);
                        let _ = ldt_write_idx(idx, new_desc);
                        frame.eflags &= !EFLAGS_CF;
                    }
                    Err((err, max)) => {
                        frame.eax = (frame.eax & !0xFFFF) | err as u32;
                        frame.ebx = (frame.ebx & !0xFFFF) | max as u32;
                        frame.eflags |= EFLAGS_CF;
                    }
                }
            } else {
                frame.eax = (frame.eax & !0xFFFF) | 9;
                frame.eflags |= EFLAGS_CF;
            }
            0
        }
        0x0200 => {
            let v = frame.ebx & 0xFF;
            let ivt_entry = unsafe { flat_read_u32(v * 4) };
            frame.ecx = (frame.ecx & !0xFFFF) | ((ivt_entry >> 16) & 0xFFFF);
            frame.edx = (frame.edx & !0xFFFF) | (ivt_entry & 0xFFFF);
            frame.eflags &= !EFLAGS_CF;
            0
        }
        0x0201 => {
            let v = frame.ebx & 0xFF;
            let ivt_entry = ((frame.ecx & 0xFFFF) << 16) | (frame.edx & 0xFFFF);
            unsafe { flat_write_u32(v * 4, ivt_entry) };
            frame.eflags &= !EFLAGS_CF;
            0
        }
        0x0202 | 0x0210 | 0x0211 => {
            let exc = (frame.ebx & 0xFF) as u32;
            if exc < 32 {
                let tbl = match ax {
                    0x0202 => dos_data().exc_vectors.as_ptr() as u32,
                    0x0210 => dos_data().pm_exc_vectors.as_ptr() as u32,
                    _ => dos_data().rm_exc_vectors.as_ptr() as u32,
                };
                let off = unsafe { flat_read_u32(tbl + exc * 8) };
                let sel = unsafe { flat_read_u16(tbl + exc * 8 + 4) };
                frame.ecx = (frame.ecx & !0xFFFF) | sel as u32;
                frame.edx = off;
                frame.eflags &= !EFLAGS_CF;
            } else {
                if ax != 0x0202 {
                    frame.eax = (frame.eax & !0xFFFF) | 0x8021;
                }
                frame.eflags |= EFLAGS_CF;
            }
            0
        }
        0x0203 | 0x0212 | 0x0213 => {
            let exc = (frame.ebx & 0xFF) as u32;
            if exc < 32 {
                let tbl = match ax {
                    0x0203 => dos_data().exc_vectors.as_mut_ptr() as u32,
                    0x0212 => dos_data().pm_exc_vectors.as_mut_ptr() as u32,
                    _ => dos_data().rm_exc_vectors.as_mut_ptr() as u32,
                };
                let use32 = unsafe { flat_read_u8(DPMI_CLIENT_USE32) } != 0;
                let off = if ax == 0x0203 && !use32 {
                    frame.edx & 0xFFFF
                } else {
                    frame.edx
                };
                unsafe {
                    flat_write_u32(tbl + exc * 8, off);
                    flat_write_u16(tbl + exc * 8 + 4, (frame.ecx & 0xFFFF) as u16);
                }
                frame.eflags &= !EFLAGS_CF;
            } else {
                if ax != 0x0203 {
                    frame.eax = (frame.eax & !0xFFFF) | 0x8021;
                }
                frame.eflags |= EFLAGS_CF;
            }
            0
        }
        0x0204 => {
            let v = frame.ebx & 0xFF;
            let off = unsafe { flat_read_u32(crate::irq::pm_vectors_addr() + v * 8) };
            let sel = unsafe { flat_read_u16(crate::irq::pm_vectors_addr() + v * 8 + 4) };
            frame.ecx = (frame.ecx & !0xFFFF) | sel as u32;
            frame.edx = off;
            frame.eflags &= !EFLAGS_CF;
            0
        }
        0x0205 => {
            let v = frame.ebx & 0xFF;
            let sel = (frame.ecx & 0xFFFF) as u16;
            let use32 = unsafe { flat_read_u8(DPMI_CLIENT_USE32) } != 0;
            let off = if use32 { frame.edx } else { frame.edx & 0xFFFF };
            unsafe {
                flat_write_u32(crate::irq::pm_vectors_addr() + v * 8, off);
                flat_write_u16(crate::irq::pm_vectors_addr() + v * 8 + 4, sel);
            }
            frame.eflags &= !EFLAGS_CF;
            0
        }
        0x0300 | 0x0301 | 0x0302 => prepare_rm_call(frame, client_ss, raw_esp, ax),
        0x0305 => {
            let use32 = unsafe { flat_read_u8(DPMI_CLIENT_USE32) } != 0;
            frame.eax &= !0xFFFF;
            frame.ebx = (frame.ebx & !0xFFFF) | ROM_SEG as u32;
            frame.ecx = (frame.ecx & !0xFFFF) | ROM_RETF16_OFF;
            if use32 {
                frame.esi = (frame.esi & !0xFFFF) | USER_INT_SEL as u32;
                frame.edi = DPMI_RETF32_OFF;
            } else {
                frame.esi = (frame.esi & !0xFFFF) | ROM_SEL as u32;
                frame.edi = ROM_RETF16_OFF;
            }
            frame.eflags &= !EFLAGS_CF;
            0
        }
        0x0306 => {
            frame.ebx = (frame.ebx & !0xFFFF) | ROM_SEG as u32;
            frame.ecx = (frame.ecx & !0xFFFF) | ROM_RAW_RM_TO_PM_OFF;
            frame.esi = (frame.esi & !0xFFFF) | ROM_SEL as u32;
            frame.edi = ROM_RAW_PM_TO_RM_OFF;
            frame.eflags &= !EFLAGS_CF;
            0
        }
        0x0400 => {
            frame.eax = (frame.eax & !0xFFFF) | 0x0100;
            frame.ebx = (frame.ebx & !0xFFFF) | 0x0005;
            frame.ecx = (frame.ecx & !0xFF) | 0x03;
            frame.edx = (frame.edx & !0xFFFF) | 0x0870;
            frame.eflags &= !EFLAGS_CF;
            0
        }
        0x0401 => {
            let use32 = unsafe { flat_read_u8(DPMI_CLIENT_USE32) } != 0;
            let off = if use32 { frame.edi } else { frame.edi & 0xFFFF };
            const CAPS: &[u8] = b"\x01\x00RetroOS DPMI Host\0";
            unsafe { copy_flat_to_sel(CAPS.as_ptr() as u32, frame.es, off, CAPS.len() as u32) };
            frame.eax &= !0xFFFF;
            frame.ecx &= !0xFFFF;
            frame.edx &= !0xFFFF;
            frame.eflags &= !EFLAGS_CF;
            0
        }
        0x0303 => {
            let use32 = unsafe { flat_read_u8(DPMI_CLIENT_USE32) } != 0;
            let mut free_idx = None;
            for i in 0..MAX_CALLBACKS {
                let slot = (dos_data().cb_table.as_mut_ptr() as u32) + (i as u32) * 16;
                if unsafe { flat_read_u16(slot + 12) } == 0 {
                    free_idx = Some(i);
                    break;
                }
            }
            if let Some(i) = free_idx {
                let slot = (dos_data().cb_table.as_mut_ptr() as u32) + (i as u32) * 16;
                let pm_off = if use32 { frame.esi } else { frame.esi & 0xFFFF };
                let struct_off = if use32 { frame.edi } else { frame.edi & 0xFFFF };
                unsafe {
                    flat_write_u32(slot, pm_off);
                    flat_write_u32(slot + 4, struct_off);
                    flat_write_u16(slot + 8, frame.ds);
                    flat_write_u16(slot + 10, frame.es);
                    flat_write_u16(slot + 12, 1);
                }
                let rm_off = ROM_CB_BASE_OFF + (i as u16) * ROM_CB_STRIDE;
                frame.ecx = (frame.ecx & !0xFFFF) | ROM_SEG as u32;
                frame.edx = (frame.edx & !0xFFFF) | rm_off as u32;
                frame.eflags &= !EFLAGS_CF;
            } else {
                frame.eflags |= EFLAGS_CF;
            }
            0
        }
        0x0304 => {
            let seg = (frame.ecx & 0xFFFF) as u16;
            let off = (frame.edx & 0xFFFF) as u16;
            if seg == ROM_SEG && off >= ROM_CB_BASE_OFF {
                let delta = off - ROM_CB_BASE_OFF;
                let idx = (delta / ROM_CB_STRIDE) as usize;
                if delta % ROM_CB_STRIDE == 0 && idx < MAX_CALLBACKS {
                    let slot = (dos_data().cb_table.as_mut_ptr() as u32) + (idx as u32) * 16;
                    unsafe { flat_write_u16(slot + 12, 0) };
                    frame.eflags &= !EFLAGS_CF;
                    return 0;
                }
            }
            frame.eflags |= EFLAGS_CF;
            0
        }
        0x0500 | 0x0501 | 0x0502 | 0x0503 | 0x0800 | 0x0801 => {
            let use32 = unsafe { flat_read_u8(DPMI_CLIENT_USE32) } != 0;
            let mut eax = frame.eax;
            let mut ebx = frame.ebx;
            let mut ecx = frame.ecx;
            let mut esi = frame.esi;
            let mut edi = frame.edi;
            let mut flags = frame.eflags;
            if extmem::handle_dpmi_mem(
                ax, use32, &mut eax, &mut ebx, &mut ecx, &mut esi, &mut edi, frame.es, &mut flags,
            ) {
                frame.eax = eax;
                frame.ebx = ebx;
                frame.ecx = ecx;
                frame.esi = esi;
                frame.edi = edi;
                frame.eflags = flags;
                0
            } else {
                1
            }
        }
        0x0507 | 0x0600 | 0x0601 | 0x0702 | 0x0703 | 0x0E01 => {
            frame.eflags &= !EFLAGS_CF;
            0
        }
        0x0A00 => {
            frame.eflags |= EFLAGS_CF;
            0
        }
        0x0900 => {
            let vcpu = arch_abi::landing::VCPU_VA as usize as *mut u32;
            let old = unsafe { core::ptr::read_volatile(vcpu) };
            let prev = u32::from(old & arch_abi::eflags::VIF_FLAG != 0);
            unsafe { core::ptr::write_volatile(vcpu, old & !arch_abi::eflags::VIF_FLAG) };
            frame.eax = (frame.eax & !0xFF) | prev;
            frame.eflags &= !EFLAGS_CF;
            0
        }
        0x0901 => {
            let vcpu = arch_abi::landing::VCPU_VA as usize as *mut u32;
            let old = unsafe { core::ptr::read_volatile(vcpu) };
            let prev = u32::from(old & arch_abi::eflags::VIF_FLAG != 0);
            unsafe { core::ptr::write_volatile(vcpu, old | arch_abi::eflags::VIF_FLAG) };
            frame.eax = (frame.eax & !0xFF) | prev;
            frame.eflags &= !EFLAGS_CF;
            0
        }
        0x0902 => {
            let vcpu = arch_abi::landing::VCPU_VA as usize as *const u32;
            let old = unsafe { core::ptr::read_volatile(vcpu) };
            let cur = u32::from(old & arch_abi::eflags::VIF_FLAG != 0);
            frame.eax = (frame.eax & !0xFF) | cur;
            frame.eflags &= !EFLAGS_CF;
            0
        }
        0x0E00 => {
            frame.eax = (frame.eax & !0xFFFF) | 0x0E00;
            frame.ebx = (frame.ebx & !0xFFFF) | 0x0041;
            frame.eflags &= !EFLAGS_CF;
            0
        }
        _ => {
            frame.eflags |= EFLAGS_CF;
            frame.eax = (frame.eax & !0xFFFF) | 0x8001;
            0
        }
    }
}
