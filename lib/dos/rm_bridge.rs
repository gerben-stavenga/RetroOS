//! 16-bit real-mode / VM86 bridge living in the 64 KiB BIOS ROM at `0xFB800`
//! (`0xF000:B800` in VM86, `ROM_SEL:B800` in 16-bit PM).
//!
//! Fixed entry points (matched by `dpmi_host.rs` and `dos/mod.rs`):
//!   - `0xB800`: `rm_retf16`        — 16-bit `retf` for DPMI `0305h` (RM / PM16)
//!   - `0xB804`: `rm_toggle_vm86`   — symmetric PM16 ↔ VM86 flip (`int 0xDF; retd`)
//!   - `0xB808`: `rm_raw_pm_to_rm`  — DPMI `0306h` raw PM → RM switch
//!   - `0xB840`: `rm_raw_rm_to_pm`  — DPMI `0306h` raw RM → PM switch
//!   - `0xB880`: `rm_call_16`       — DPMI `0300h`/`0301h`/`0302h` RM call bridge

#![no_std]
#![no_main]

use core::arch::{asm, naked_asm};
use dos_abi::{
    DLL_RAW_RM_TO_PM_OFF, DLL_RM_CALL_DONE_OFF, DLL_VM86_ENTRY_OFF, DPMI_ACTIVE_FRAME,
    DPMI_JMP_OFF, DPMI_TOGGLE_STACK_TOP, LOW_MEM_SEL, USER_INT_SEL,
};

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {
        unsafe { asm!("ud2", options(noreturn)) };
    }
}

#[unsafe(naked)]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.retf16")]
pub unsafe extern "C" fn rm_retf16() {
    naked_asm!(".byte 0xCB");
}

#[unsafe(naked)]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.toggle_vm86")]
pub unsafe extern "C" fn rm_toggle_vm86() {
    naked_asm!(".byte 0xCD, 0xDF, 0x66, 0xC3");
}

#[unsafe(naked)]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.raw_pm_to_rm")]
pub unsafe extern "C" fn rm_raw_pm_to_rm() {
    naked_asm!(
        ".code16",
        "ror eax, 16",
        "mov ax, {low_mem_sel}",
        "mov ss, ax",
        "mov esp, {toggle_top}",
        "ror eax, 16",
        "mov word ptr ss:[{jmp_off}], di",
        "mov word ptr ss:[{jmp_off} + 2], si",
        "call {toggle}",
        "mov ds, ax",
        "mov es, cx",
        "mov ss, dx",
        "mov sp, bx",
        ".byte 0x65, 0xFF, 0x2E",
        ".word {jmp_off}",
        ".code32",
        low_mem_sel = const LOW_MEM_SEL,
        toggle_top = const DPMI_TOGGLE_STACK_TOP,
        jmp_off = const DPMI_JMP_OFF,
        toggle = sym rm_toggle_vm86,
    );
}

#[unsafe(naked)]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.raw_rm_to_pm")]
pub unsafe extern "C" fn rm_raw_rm_to_pm() {
    naked_asm!(
        ".code16",
        "ror eax, 16",
        "xor ax, ax",
        "mov ss, ax",
        "mov sp, {toggle_top}",
        "ror eax, 16",
        "call {toggle}",
        ".byte 0xEA",
        ".word {dll_entry}",
        ".word {user_int_sel}",
        ".code32",
        toggle_top = const DPMI_TOGGLE_STACK_TOP,
        toggle = sym rm_toggle_vm86,
        dll_entry = const DLL_RAW_RM_TO_PM_OFF,
        user_int_sel = const USER_INT_SEL,
    );
}

#[unsafe(naked)]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.rm_call")]
pub unsafe extern "C" fn rm_call_16() {
    naked_asm!(
        ".code16",
        "call {toggle}",
        "mov bp, sp",
        // Save the caller's virtual IF (bit 9 of VM86 PUSHF under VME/monitor)
        // so `rm_call_ret_16` restores it before toggling back to PM.
        "pushf",
        "pop word ptr ds:[bp + 0x4A]",
        "cmp word ptr ds:[bp + 0x30], 0",
        "je 1f",
        "mov ss, word ptr ds:[bp + 0x30]",
        "mov sp, word ptr ds:[bp + 0x2E]",
        "1:",
        "cmp byte ptr ds:[bp + 0x38], 0",
        "jnz 2f",
        "push word ptr ds:[bp + 0x20]",
        "2:",
        "push cs",
        ".byte 0x68",
        ".word {rm_ret}",
        "push word ptr ds:[bp + 0x36]",
        "push word ptr ds:[bp + 0x34]",
        "push word ptr ds:[bp + 0x32]",
        "mov es, word ptr ds:[bp + 0x22]",
        "mov fs, word ptr ds:[bp + 0x26]",
        "mov gs, word ptr ds:[bp + 0x28]",
        "mov eax, dword ptr ds:[bp + 0x1C]",
        "mov ecx, dword ptr ds:[bp + 0x18]",
        "mov edx, dword ptr ds:[bp + 0x14]",
        "mov ebx, dword ptr ds:[bp + 0x10]",
        "mov esi, dword ptr ds:[bp + 0x04]",
        "mov edi, dword ptr ds:[bp + 0x00]",
        "push word ptr ds:[bp + 0x24]",
        "mov ebp, dword ptr ds:[bp + 0x08]",
        "pop ds",
        "iret",
        ".code32",
        toggle = sym rm_toggle_vm86,
        rm_ret = sym rm_call_ret_16,
    );
}

#[unsafe(naked)]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.rm_call")]
pub unsafe extern "C" fn rm_call_ret_16() {
    naked_asm!(
        ".code16",
        "pushf",
        "push ds",
        "push ebp",
        "xor bp, bp",
        "mov ds, bp",
        "mov bp, word ptr ds:[{active_frame}]",
        "mov dword ptr ds:[bp + 0x00], edi",
        "mov dword ptr ds:[bp + 0x04], esi",
        "mov dword ptr ds:[bp + 0x10], ebx",
        "mov dword ptr ds:[bp + 0x14], edx",
        "mov dword ptr ds:[bp + 0x18], ecx",
        "mov dword ptr ds:[bp + 0x1C], eax",
        "mov word ptr ds:[bp + 0x22], es",
        "mov word ptr ds:[bp + 0x26], fs",
        "mov word ptr ds:[bp + 0x28], gs",
        "pop dword ptr ds:[bp + 0x08]",
        "pop word ptr ds:[bp + 0x24]",
        "pop word ptr ds:[bp + 0x20]",
        "xor ax, ax",
        "mov ss, ax",
        "mov sp, bp",
        // Restore the PM caller's virtual IF before toggling back to PM
        // (Ring-3 `iretd` at IOPL=1 does not restore VIF).
        "push word ptr ds:[bp + 0x4A]",
        "popf",
        "call {toggle}",
        ".byte 0xEA",
        ".word {dll_done}",
        ".word {user_int_sel}",
        ".code32",
        active_frame = const DPMI_ACTIVE_FRAME,
        toggle = sym rm_toggle_vm86,
        dll_done = const DLL_RM_CALL_DONE_OFF,
        user_int_sel = const USER_INT_SEL,
    );
}

#[unsafe(naked)]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.vm86_xms")]
pub unsafe extern "C" fn rm_vm86_xms() {
    naked_asm!(
        ".code16",
        ".byte 0x66, 0x6A, 0xFE",
        "jmp {to_dll}",
        ".code32",
        to_dll = sym rm_to_dll_16,
    );
}

#[unsafe(naked)]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.vm86_int67")]
pub unsafe extern "C" fn rm_vm86_int67() {
    naked_asm!(
        ".code16",
        ".byte 0x66, 0x6A, 0x67",
        "jmp {to_dll}",
        ".code32",
        to_dll = sym rm_to_dll_16,
    );
}

#[unsafe(naked)]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.vm86_int21")]
pub unsafe extern "C" fn rm_vm86_int21() {
    naked_asm!(
        ".code16",
        ".byte 0x66, 0x6A, 0x21",
        "jmp {to_dll}",
        ".code32",
        to_dll = sym rm_to_dll_16,
    );
}

#[unsafe(naked)]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.vm86_int2f")]
pub unsafe extern "C" fn rm_vm86_int2f() {
    naked_asm!(
        ".code16",
        ".byte 0x66, 0x6A, 0x2F",
        "jmp {to_dll}",
        ".code32",
        to_dll = sym rm_to_dll_16,
    );
}

/// Return path from 32-bit `DOS.DLL` back to VM86 caller.
/// Entered at `ROM_SEL:0xB990` with `EAX = 0` (handled -> `iret`) or
/// `EAX = ROM_VEC_OFF + vec` (unhandled -> kernel trap stub), `DX = rm_ss`, `BX = rm_sp`.
#[unsafe(naked)]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.from_dll")]
pub unsafe extern "C" fn rm_from_dll_16() {
    naked_asm!(
        ".code16",
        "call {toggle}",
        "mov ss, dx",
        "mov sp, bx",
        "test ax, ax",
        "jz 1f",
        "cmp ax, 1",
        "je 2f",
        "mov bp, sp",
        "mov word ptr ss:[bp + 40], ax",
        "pop gs",
        "pop fs",
        "pop es",
        "pop ds",
        "popad",
        ".byte 0xC2, 0x02, 0x00",
        "1:",
        "pop gs",
        "pop fs",
        "pop es",
        "pop ds",
        "popad",
        "add sp, 4",
        "iret",
        "2:",
        "pop gs",
        "pop fs",
        "pop es",
        "pop ds",
        "popad",
        "add sp, 4",
        ".byte 0xCB",
        ".code32",
        toggle = sym rm_toggle_vm86,
    );
}

/// Bridge a VM86 software interrupt into 32-bit flat `DOS.DLL` (`0xBF00_0000`)
/// via `rm_toggle_vm86` (`INT 0xDF`, 0 KVM VM exits).
#[unsafe(naked)]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.to_dll")]
pub unsafe extern "C" fn rm_to_dll_16() {
    naked_asm!(
        ".code16",
        "pushad",
        "push ds",
        "push es",
        "push fs",
        "push gs",
        "mov dx, ss",
        "mov bx, sp",
        "xor ax, ax",
        "mov ss, ax",
        "mov sp, {toggle_top}",
        "call {toggle}",
        ".byte 0xEA",
        ".word {dll_entry}",
        ".word {user_int_sel}",
        ".code32",
        toggle_top = const DPMI_TOGGLE_STACK_TOP,
        toggle = sym rm_toggle_vm86,
        dll_entry = const DLL_VM86_ENTRY_OFF,
        user_int_sel = const USER_INT_SEL,
    );
}
