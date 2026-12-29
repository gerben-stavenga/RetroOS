; 32-bit Ring-3 DOS/DPMI personality DLL entry stubs & mode-switch trampolines.
;
; Assembled with NASM (`-fwin32`) and linked FIRST into PE `DOS.DLL` so
; `_dpmi_vec_table` lands at exact RVA 0x1000 (`DOS_DLL_BASE = 0xBF00_1000`).
; All segment `push`/`pop` are native 32-bit in `bits 32` mode.

bits 32

%include "lib/dos/bios_syms.inc"
%include "arch-abi/ring3/regs_frame.inc"

%define USER_CS                 0x23
%define USER_DS                 0x2B
%define ROM_SEL                 0x27
%define ROM_SEG                 0xF000
%define LOW_MEM_SEL             0x2F
%define USER_INT_SEL            0x3F

%define DPMI_CLIENT_USE32       0x0D00
%define DPMI_JMP_OFF            0x0D06
%define DPMI_RAW_PM_SS          0x0D0E
%define DPMI_RAW_PM_ESP         0x0D10
%define DPMI_JMP_SEL            0x0D0A
%define DPMI_ACTIVE_FRAME       0x0D0C
%define DPMI_TOGGLE_STACK_TOP   0x0D30
%define LOWMEM_VM86_SP_ADDR     0x17B0

%define DLL_HEADER_MAGIC        0x534F4452
%define DLL_CB_RET_OFF          0x0868
%define DLL_INT31_FB_OFF        0x0890
%define DLL_VEC_FB_POP_OFF      0x0900
%define DLL_CHAIN_FB_POP_OFF    0x0920
%define DLL_PM16_RET_OFF        0x0940

%define DOS_RUNTIME_VA          0xBFF41000
%define DOS_RT_IRQ_DEFERRED_OFF 0x18
%define DOS_RT_WIN16_OFF        0x1E
%define SYS_SIGRETURN           119

extern _DOS_DATA
extern _PM_VECTORS_DATA
extern _EXC_CTX_DATA
extern _IRQ_CTX_DATA
extern _ROM_ENTRY
extern _dos_enter_rom_vm86
extern _PF_STACK
extern _IRQ_STACK
extern _MAIN_STACK
extern _arch_ipc_page
extern _arch_regs_page
extern _arch_regs_resume32
extern _DOS_VCPU
extern _DOS_GP_PASSTHROUGH
extern _DOS_EXC_TABLE
extern _dos_unhandled_trap

extern _boot_load
extern _dpmi_dispatch
extern _dpmi_chain_dispatch
extern _dpmi_rm_call_finish
extern _dos_vm86_dispatch
extern _dos_cb_prepare
extern _dos_cb_finish
extern _dos_exc_build_frame
extern _dos_exc_parse_return
extern _vbe_pm_rust
extern _user_irq_dispatch
extern _dos_aulldiv
extern _dos_aullrem
extern _dos_alldiv
extern _dos_allrem

global _dpmi_vec_table
global __chkstk
global __aulldiv
global __aullrem
global __alldiv
global __allrem

section .text code align=4096

; ============================================================================
; Page 0 (`DOS_DLL_BASE + 0x000..0xFFF`, entered via `USER_INT_SEL`, < 0x1000)
; ============================================================================

_dpmi_vec_table:
%assign idx 0
%rep 256
    db 0x6A, idx
    jmp near _dpmi_vec_common
    times (8 - (($ - _dpmi_vec_table) - idx * 8)) db 0x90
%assign idx idx + 1
%endrep

; 0x0800: fallback int3 for unhooked non-specialized vectors.
times (0x0800 - ($ - _dpmi_vec_table)) db 0x90
L_dpmi_vec_fallback:
    int3
    nop
    nop
    nop

; 0x0804: fallback int3 for chained default BIOS handlers.
times (0x0804 - ($ - _dpmi_vec_table)) db 0x90
L_dpmi_chain_fallback:
    int3
    nop
    nop
    nop

; 0x0808: 6 x 8-byte chainable default BIOS/DOS handlers.
times (0x0808 - ($ - _dpmi_vec_table)) db 0x90
%macro CHAIN_STUB 1
    db 0x6A, %1
    jmp near _dpmi_chain_common
    nop
%endmacro
    CHAIN_STUB 0x16
    CHAIN_STUB 0x1A
    CHAIN_STUB 0x1C
    CHAIN_STUB 0x28
    CHAIN_STUB 0x4B
    CHAIN_STUB 0x21

; 0x0838: 32-bit retf for 0305h PM32 state save/restore.
times (0x0838 - ($ - _dpmi_vec_table)) db 0x90
    retf

; 0x0840: entry from rm_bridge (rm_raw_rm_to_pm) -> flat USER_CS.
times (0x0840 - ($ - _dpmi_vec_table)) db 0x90
    db 0xEA
    dd _dpmi_raw_rm_to_pm_32
    dw USER_CS

; 0x0848: entry from rm_bridge (rm_call_ret_16) -> flat USER_CS.
times (0x0848 - ($ - _dpmi_vec_table)) db 0x90
    db 0xEA
    dd _dpmi_rm_call_done_32
    dw USER_CS

; 0x0850: entry from rm_bridge (rm_to_dll_16) -> flat USER_CS.
times (0x0850 - ($ - _dpmi_vec_table)) db 0x90
    db 0xEA
    dd _dos_vm86_32
    dw USER_CS

; 0x0858: DPMI 0306h raw mode switch PM -> RM, jumped to by the client.
times (0x0858 - ($ - _dpmi_vec_table)) db 0x90
    db 0xEA
    dd _dpmi_raw_pm_to_rm_32
    dw USER_CS

; 0x0860: DPMI 0303h RM callback entry from rm_cb_to_dll_16.
times (0x0860 - ($ - _dpmi_vec_table)) db 0x90
    db 0xEA
    dd _dos_cb_entry_32
    dw USER_CS

; 0x0868: DPMI 0303h PM callback IRET return target.
times (0x0868 - ($ - _dpmi_vec_table)) db 0x90
    db 0xEA
    dd _dos_cb_ret_32
    dw USER_CS

; 0x0870: Ring-0 -> Ring-3 DPMI exception dispatch entry (in USER_CS).
times (0x0870 - ($ - _dpmi_vec_table)) db 0x90
    jmp near _dos_exc_entry_32

; 0x0878: DPMI 0.9 exception handler RETF target.
times (0x0878 - ($ - _dpmi_vec_table)) db 0x90
    db 0xEA
    dd _dos_exc_ret_v09_32
    dw USER_CS

; 0x0880: DPMI 1.0 exception handler ADD ESP, 0x20; RETF target.
times (0x0880 - ($ - _dpmi_vec_table)) db 0x90
    db 0xEA
    dd _dos_exc_ret_v10_32
    dw USER_CS

; 0x0888: Ring-3 DOS boot handoff entry (CS = USER_CS).
times (0x0888 - ($ - _dpmi_vec_table)) db 0x90
    jmp near _dos_boot_entry_32

; 0x0890: Kernel INT 31h fallback stub in USER_INT_SEL.
times (0x0890 - ($ - _dpmi_vec_table)) db 0x90
L_int31_fallback:
    o16 pop gs
    o16 pop fs
    o16 pop es
    o16 pop ds
    popad
    add esp, 4
    int3
    jnc .cf_clear
    push eax
    mov eax, ss
    lar eax, eax
    test eax, 0x00400000
    mov eax, esp
    jnz .cf_set_32
    movzx eax, sp
.cf_set_32:
    or dword [ss:eax + 12], 1
    pop eax
    iretd
.cf_clear:
    push eax
    mov eax, ss
    lar eax, eax
    test eax, 0x00400000
    mov eax, esp
    jnz .cf_clr_32
    movzx eax, sp
.cf_clr_32:
    and dword [ss:eax + 12], ~1
    pop eax
    iretd

; 0x0900: Non-0x31 vector fallback pop stub in USER_INT_SEL.
times (0x0900 - ($ - _dpmi_vec_table)) db 0x90
L_dpmi_vec_fallback_pop:
    jmp near L_dpmi_vec_fallback_pop_body

; 0x0920: Chainable default BIOS handler fallback pop stub in USER_INT_SEL.
times (0x0920 - ($ - _dpmi_vec_table)) db 0x90
L_dpmi_chain_fallback_pop:
    jmp near L_dpmi_chain_fallback_pop_body

; 0x0940: Return trampoline for PM16 hooked interrupt handlers (IRETW / RETF 2).
times (0x0940 - ($ - _dpmi_vec_table)) db 0x90
L_pm16_hook_return:
    pushfd
    push eax
    push edx
    mov ax, ss
    lar eax, eax
    test eax, 0x00400000
    mov eax, esp
    jnz .is32
    movzx eax, sp
.is32:
    mov edx, dword [ss:eax + 8]
    and edx, 0x0CD5
    and dword [ss:eax + 20], ~0x0CD5
    or dword [ss:eax + 20], edx
    pop edx
    pop eax
    add esp, 4
    iretd

; 0x09A0: Copy fallback frame to IPC_VA[4048..4064] before popping & trapping.
times (0x09A0 - ($ - _dpmi_vec_table)) db 0x90
L_dpmi_vec_fallback_pop_body:
    mov ax, USER_DS
    mov gs, ax
    mov ax, ss
    lar eax, eax
    test eax, 0x00400000
    mov eax, esp
    jnz .v32
    movzx eax, sp
.v32:
    mov edx, dword [ss:eax + 40]
    mov dword [gs:_arch_ipc_page + 0xFD0], edx
    mov edx, dword [ss:eax + 44]
    mov dword [gs:_arch_ipc_page + 0xFD4], edx
    mov edx, dword [ss:eax + 48]
    mov dword [gs:_arch_ipc_page + 0xFD8], edx
    mov edx, dword [ss:eax + 52]
    mov dword [gs:_arch_ipc_page + 0xFDC], edx
    o16 pop gs
    o16 pop fs
    o16 pop es
    o16 pop ds
    popad
    jmp near L_dpmi_vec_fallback

L_dpmi_chain_fallback_pop_body:
    mov ax, USER_DS
    mov gs, ax
    mov ax, ss
    lar eax, eax
    test eax, 0x00400000
    mov eax, esp
    jnz .c32
    movzx eax, sp
.c32:
    mov edx, dword [ss:eax + 40]
    mov dword [gs:_arch_ipc_page + 0xFD0], edx
    o16 pop gs
    o16 pop fs
    o16 pop es
    o16 pop ds
    popad
    jmp near L_dpmi_chain_fallback

; 0x0E00: Rust target for BIOS.ROM's pm_vbe_entry trampoline.
times (0x0E00 - ($ - _dpmi_vec_table)) db 0x90
    jmp near _vbe_pm_rust

; 0x0F00: DosDllHeader export table.
times (0x0F00 - ($ - _dpmi_vec_table)) db 0x00
    dd DLL_HEADER_MAGIC
    dd _IRQ_STACK + 16384
    dd _MAIN_STACK + 32768
    dd _MAIN_STACK
    dd _DOS_DATA
    dd _IRQ_CTX_DATA
    dd _EXC_CTX_DATA
    dd _PM_VECTORS_DATA
    dd _dos_trap_entry
    dd _arch_regs_page
    dd _arch_ipc_page

; 0x0FD0: Ring-0 -> Ring-3 IRQ delivery / continuation entry (CS = USER_CS).
times (0x0FD0 - ($ - _dpmi_vec_table)) db 0x90
    cld
    push edx
    push ecx
    call _user_irq_dispatch
    ud2

times (0x1000 - ($ - _dpmi_vec_table)) db 0x90

; ============================================================================
; Ring-3 DOS/DPMI entry trampolines
; ============================================================================

; MSVC x86 __chkstk: allocates EAX bytes on the stack (preserves all regs).
__chkstk:
    sub esp, eax
    push dword [esp + eax]
    ret 4

%macro STDCALL_64_WRAP 2
%1:
    push dword [esp + 16]
    push dword [esp + 16]
    push dword [esp + 16]
    push dword [esp + 16]
    call %2
    add esp, 16
    ret 16
%endmacro

STDCALL_64_WRAP __aulldiv, _dos_aulldiv
STDCALL_64_WRAP __aullrem, _dos_aullrem
STDCALL_64_WRAP __alldiv,  _dos_alldiv
STDCALL_64_WRAP __allrem,  _dos_allrem

; ----------------------------------------------------------------------------
; Into VM86. Only ring 0 can set EFLAGS.VM, so DOS.DLL stages the frame in
; `_ROM_ENTRY` (`burst::RomEntry`, 32-bit slots) and `_dos_enter_rom_vm86`
; hands it to the kernel's frame resume.
; ----------------------------------------------------------------------------
%define RE_EAX    0x00
%define RE_EBX    0x04
%define RE_ECX    0x08
%define RE_EDX    0x0C
%define RE_ESI    0x10
%define RE_EDI    0x14
%define RE_EBP    0x18
%define RE_SP     0x1C
%define RE_IP     0x20
%define RE_CS     0x24
%define RE_SS     0x28
%define RE_DS     0x2C
%define RE_ES     0x30
%define RE_FLAGS  0x34

; Enter BIOS.ROM's VM86 code at F000:%1 with the current general registers
; and flags, SP = ESP (SS has base 0), and SS = DS = ES = 0.
%macro ENTER_ROM_VM86 1
    mov gs, [cs:L_user_ds_sel]
    mov [gs:_ROM_ENTRY + RE_SP], esp
    mov dword [gs:_ROM_ENTRY + RE_IP], %1
    mov dword [gs:_ROM_ENTRY + RE_CS], ROM_SEG
    mov dword [gs:_ROM_ENTRY + RE_SS], 0
    mov dword [gs:_ROM_ENTRY + RE_DS], 0
    mov dword [gs:_ROM_ENTRY + RE_ES], 0
    jmp L_enter_vm86_staged
%endmacro

L_user_ds_sel:
    dw USER_DS

; GS = USER_DS; SP/IP/segments already staged. Nothing here writes the
; caller's stack (a raw-switching client's stack must stay untouched), and
; nothing before the `pushfd` changes the flags.
L_enter_vm86_staged:
    mov [gs:_ROM_ENTRY + RE_EAX], eax
    mov [gs:_ROM_ENTRY + RE_EBX], ebx
    mov [gs:_ROM_ENTRY + RE_ECX], ecx
    mov [gs:_ROM_ENTRY + RE_EDX], edx
    mov [gs:_ROM_ENTRY + RE_ESI], esi
    mov [gs:_ROM_ENTRY + RE_EDI], edi
    mov [gs:_ROM_ENTRY + RE_EBP], ebp
    mov ax, USER_DS
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov esp, dword [_DOS_DATA]
    pushfd
    pop dword [_ROM_ENTRY + RE_FLAGS]
    cld
    call _dos_enter_rom_vm86
    ud2

; DPMI 0306h raw switch PM -> RM: AX = DS, CX = ES, DX = SS, (E)BX = (E)SP,
; SI = CS, (E)DI = (E)IP; the other registers carry over. The client's PM
; SS:ESP is kept at DPMI_RAW_PM_SS/ESP for the switch back.
_dpmi_raw_pm_to_rm_32:
    mov gs, [cs:L_user_ds_sel]
    mov [gs:DPMI_RAW_PM_SS], ss
    mov [gs:DPMI_RAW_PM_ESP], esp
    mov [gs:_ROM_ENTRY + RE_DS], eax
    mov [gs:_ROM_ENTRY + RE_ES], ecx
    mov [gs:_ROM_ENTRY + RE_SS], edx
    mov [gs:_ROM_ENTRY + RE_SP], ebx
    mov [gs:_ROM_ENTRY + RE_CS], esi
    mov [gs:_ROM_ENTRY + RE_IP], edi
    jmp L_enter_vm86_staged

_dos_boot_entry_32:
    mov esp, _MAIN_STACK + 32768
    mov dword [_DOS_DATA], esp
    sub esp, 24
    cld
    push esp
    call _boot_load
    add esp, 4
    mov eax, dword [esp + 0]
    mov edx, dword [esp + 4]
    mov ebx, dword [esp + 8]
    mov esi, dword [esp + 12]
    mov edi, dword [esp + 16]
    mov cx, LOW_MEM_SEL
    mov ss, cx
    mov esp, DPMI_TOGGLE_STACK_TOP
    ENTER_ROM_VM86 ROM_BOOT_ENTER_16_OFF

_dpmi_vec_common:
    pushfd
    push eax
    push edx
    push ebp
    mov eax, gs
    push eax
    mov ax, ss
    lar eax, eax
    test eax, 0x00400000
    mov ebp, esp
    jnz .ss32
    movzx ebp, sp
.ss32:
    mov ax, USER_DS
    mov gs, ax
    movzx eax, byte [ss:ebp + 20]
    cmp byte [gs:DOS_RUNTIME_VA + DOS_RT_WIN16_OFF], 0
    je .not_win16
    cmp eax, 0x21
    je .to_rust
    cmp eax, 0x2F
    je .to_rust
    cmp eax, 0x1A
    je .to_rust
    mov edx, dword [ss:ebp + 20]
    mov dword [gs:_arch_ipc_page + 0xFD0], edx
    mov edx, dword [ss:ebp + 24]
    mov dword [gs:_arch_ipc_page + 0xFD4], edx
    mov edx, dword [ss:ebp + 28]
    mov dword [gs:_arch_ipc_page + 0xFD8], edx
    mov edx, dword [ss:ebp + 32]
    mov dword [gs:_arch_ipc_page + 0xFDC], edx
    pop eax
    mov gs, ax
    pop ebp
    pop edx
    pop eax
    popfd
    jmp near L_dpmi_vec_fallback
.not_win16:
    cmp eax, 0x31
    je .to_rust
    movzx edx, word [gs:_PM_VECTORS_DATA + eax * 8 + 4]
    cmp edx, ROM_SEL
    je .to_rust
    cmp edx, USER_INT_SEL
    je .to_rust
    cmp byte [gs:DPMI_CLIENT_USE32], 0
    je .pm16_hook

    ; PM32 hook dispatch (0 traps)
    sub esp, 4
    mov edx, dword [ss:ebp + 0]
    mov dword [ss:ebp - 4], edx
    mov edx, dword [ss:ebp + 4]
    mov dword [ss:ebp + 0], edx
    mov edx, dword [ss:ebp + 8]
    mov dword [ss:ebp + 4], edx
    mov edx, dword [ss:ebp + 12]
    mov dword [ss:ebp + 8], edx
    mov edx, dword [ss:ebp + 16]
    mov dword [ss:ebp + 12], edx
    mov edx, dword [gs:_PM_VECTORS_DATA + eax * 8]
    mov dword [ss:ebp + 16], edx
    movzx edx, word [gs:_PM_VECTORS_DATA + eax * 8 + 4]
    mov dword [ss:ebp + 20], edx
    pop eax
    mov gs, ax
    pop ebp
    pop edx
    pop eax
    popfd
    retf

.pm16_hook:
    sub esp, 10
    mov edx, dword [ss:ebp + 0]
    mov dword [ss:ebp - 10], edx
    mov edx, dword [ss:ebp + 4]
    mov dword [ss:ebp - 6], edx
    mov edx, dword [ss:ebp + 8]
    mov dword [ss:ebp - 2], edx
    mov edx, dword [ss:ebp + 12]
    mov dword [ss:ebp + 2], edx
    mov edx, dword [ss:ebp + 16]
    mov dword [ss:ebp + 6], edx
    movzx eax, byte [ss:ebp + 20]
    mov edx, dword [gs:_PM_VECTORS_DATA + eax * 8]
    mov dword [ss:ebp + 10], edx
    movzx edx, word [gs:_PM_VECTORS_DATA + eax * 8 + 4]
    mov dword [ss:ebp + 14], edx
    mov word [ss:ebp + 18], DLL_PM16_RET_OFF
    mov word [ss:ebp + 20], USER_INT_SEL
    mov ax, word [ss:ebp + 32]
    mov word [ss:ebp + 22], ax
    pop eax
    mov gs, ax
    pop ebp
    pop edx
    pop eax
    popfd
    retf

.to_rust:
    pop eax
    mov gs, ax
    pop ebp
    pop edx
    pop eax
    popfd
    jmp near _dpmi_rust_entry

_dpmi_rust_entry:
    pushad
    o16 push ds
    o16 push es
    o16 push fs
    o16 push gs
    mov ax, ss
    mov ds, ax
    movzx edx, ax
    lar eax, eax
    test eax, 0x00400000
    mov esi, esp
    mov ebx, esp
    jnz .ss32
    movzx esi, sp
.ss32:
    mov ax, USER_DS
    mov es, ax
    mov edi, dword [es:_DOS_DATA]
    test edi, edi
    jnz .have_sp
    mov edi, _MAIN_STACK + 32768
.have_sp:
    sub edi, 68
    mov dword [es:_DOS_DATA], edi
    mov dword [es:edi + 56], edx
    mov dword [es:edi + 60], ebx
    mov dword [es:edi + 64], esi
    cld
    mov ecx, 14
    rep movsd
    sub edi, 56
    mov ds, ax
    mov fs, ax
    mov gs, ax
    mov ss, ax
    mov esp, edi
    db 0xEA
    dd _dpmi_rust_flat
    dw USER_CS

_dpmi_chain_common:
    pushad
    o16 push ds
    o16 push es
    o16 push fs
    o16 push gs
    mov ax, ss
    mov ds, ax
    movzx edx, ax
    lar eax, eax
    test eax, 0x00400000
    mov esi, esp
    mov ebx, esp
    jnz .ss32
    movzx esi, sp
.ss32:
    mov ax, USER_DS
    mov es, ax
    mov edi, dword [es:_DOS_DATA]
    test edi, edi
    jnz .have_sp
    mov edi, _MAIN_STACK + 32768
.have_sp:
    sub edi, 68
    mov dword [es:_DOS_DATA], edi
    mov dword [es:edi + 56], edx
    mov dword [es:edi + 60], ebx
    mov dword [es:edi + 64], esi
    cld
    mov ecx, 14
    rep movsd
    sub edi, 56
    mov ds, ax
    mov fs, ax
    mov gs, ax
    mov ss, ax
    mov esp, edi
    db 0xEA
    dd _dpmi_chain_flat
    dw USER_CS

_dpmi_rust_flat:
    push dword [esp + 64]
    push dword [esp + 64]
    push dword [esp + 64]
    lea eax, [esp + 12]
    push eax
    call _dpmi_dispatch
    add esp, 16
    mov ebx, eax
    cmp ebx, 3
    je .rm_call
    mov es, word [esp + 56]
    mov edi, dword [esp + 64]
    mov esi, esp
    cld
    mov ecx, 14
    rep movsd
    mov edx, dword [esp + 56]
    mov eax, dword [esp + 60]
    lea ecx, [esp + 68]
    mov dword [_DOS_DATA], ecx
    mov ss, dx
    mov esp, eax
    test ebx, ebx
    jnz .fallback
    o16 pop gs
    o16 pop fs
    o16 pop es
    o16 pop ds
    popad
    add esp, 4
    iretd
.fallback:
    cmp ebx, 2
    je .vec_fb
    db 0xEA
    dd DLL_INT31_FB_OFF
    dw USER_INT_SEL
.vec_fb:
    cmp byte [DOS_RUNTIME_VA + DOS_RT_WIN16_OFF], 0
    jne .win16_fb
    db 0xEA
    dd DLL_VEC_FB_POP_OFF
    dw USER_INT_SEL
.win16_fb:
    jmp near L_dpmi_vec_fallback_pop
.rm_call:
    mov ax, LOW_MEM_SEL
    mov ss, ax
    movzx esp, word [DPMI_ACTIVE_FRAME]
    ENTER_ROM_VM86 ROM_RM_CALL_16_OFF

_dpmi_chain_flat:
    push dword [esp + 64]
    push dword [esp + 64]
    push dword [esp + 64]
    lea eax, [esp + 12]
    push eax
    call _dpmi_chain_dispatch
    add esp, 16
    mov ebx, eax
    cmp ebx, 3
    je .rm_call
    mov es, word [esp + 56]
    mov edi, dword [esp + 64]
    mov esi, esp
    cld
    mov ecx, 14
    rep movsd
    mov edx, dword [esp + 56]
    mov eax, dword [esp + 60]
    lea ecx, [esp + 68]
    mov dword [_DOS_DATA], ecx
    mov ss, dx
    mov esp, eax
    test ebx, ebx
    jz .ret32
    cmp ebx, 1
    je .ret16
    db 0xEA
    dd DLL_CHAIN_FB_POP_OFF
    dw USER_INT_SEL
.ret32:
    o16 pop gs
    o16 pop fs
    o16 pop es
    o16 pop ds
    popad
    add esp, 4
    iretd
.ret16:
    o16 pop gs
    o16 pop fs
    o16 pop es
    o16 pop ds
    popad
    add esp, 4
    db 0x66, 0xCF
.rm_call:
    mov ax, LOW_MEM_SEL
    mov ss, ax
    movzx esp, word [DPMI_ACTIVE_FRAME]
    ENTER_ROM_VM86 ROM_RM_CALL_16_OFF

_dpmi_raw_rm_to_pm_32:
    push ebp
    movzx ebp, si
    lar ebp, ebp
    test ebp, 0x00400000
    jnz .cs32
    movzx edi, di
.cs32:
    movzx ebp, dx
    lar ebp, ebp
    test ebp, 0x00400000
    jnz .ss32
    movzx ebx, bx
.ss32:
    pop ebp
    mov dword [gs:DPMI_JMP_OFF], edi
    mov word [gs:DPMI_JMP_SEL], si
    mov ds, ax
    mov es, cx
    xor eax, eax
    mov fs, ax
    mov ss, dx
    mov esp, ebx
    jmp far [gs:DPMI_JMP_OFF]

_dpmi_rm_call_done_32:
    mov eax, esp
    mov dx, USER_DS
    mov ds, dx
    mov es, dx
    mov fs, dx
    mov gs, dx
    mov ss, dx
    mov esp, dword [_DOS_DATA]
    cld
    push esp
    push eax
    call _dpmi_rm_call_finish
    add esp, 8
    mov ss, dx
    mov esp, eax
    test edx, 0x00020000
    jnz .ret16
    o16 pop gs
    o16 pop fs
    o16 pop es
    o16 pop ds
    popad
    add esp, 4
    iretd
.ret16:
    o16 pop gs
    o16 pop fs
    o16 pop es
    o16 pop ds
    popad
    add esp, 4
    db 0x66, 0xCF

_dos_vm86_32:
    movzx ebx, bx
    movzx edx, word [ebx + 52]
    movzx ecx, word [ebx + 50]
    mov eax, dword [_DOS_DATA]
    sub eax, 16
    mov dword [_DOS_DATA], eax
    mov esp, eax
    mov dword [esp + 12], ebx
    mov dword [esp + 8], ecx
    mov dword [esp + 4], edx
    mov dword [esp], ebx
    cld
    call _dos_vm86_dispatch
    cmp eax, 0xFFFFFFFF
    je .dpmi_enter
    mov ebx, dword [esp + 12]
    lea ecx, [esp + 16]
    mov dword [_DOS_DATA], ecx
    mov cx, LOW_MEM_SEL
    mov ss, cx
    mov esp, DPMI_TOGGLE_STACK_TOP
    ENTER_ROM_VM86 ROM_FROM_DLL_16_OFF
.dpmi_enter:
    mov ebp, dword [esp + 12]
    lea eax, [ebp + 54]
    mov word [LOWMEM_VM86_SP_ADDR], ax
    lea ecx, [esp + 16]
    mov dword [_DOS_DATA], ecx
    movzx eax, word [ebp + 44]
    movzx ecx, word [ebp + 42]
    mov dx, word [ebp + 40]
    mov ss, dx
    mov esp, ecx
    push dword 0x87
    push eax
    mov edi, dword [ds:ebp + 8]
    mov esi, dword [ds:ebp + 12]
    mov ebx, dword [ds:ebp + 24]
    mov edx, dword [ds:ebp + 28]
    mov ecx, dword [ds:ebp + 32]
    mov eax, dword [ds:ebp + 36]
    mov ebp, dword [ds:ebp + 16]
    push eax
    mov ax, 0x97
    mov es, ax
    xor ax, ax
    mov fs, ax
    mov gs, ax
    mov ax, 0x8F
    mov ds, ax
    pop eax
    clc
    retf

_dos_cb_entry_32:
    movzx edx, dx
    movzx ebx, bx
    mov eax, dword [_DOS_DATA]
    sub eax, 48
    mov dword [_DOS_DATA], eax
    mov esp, eax
    cld
    lea ecx, [esp + 16]
    push ecx
    push ebx
    push edx
    call _dos_cb_prepare
    add esp, 12
    lea ebx, [esp + 16]
    mov ss, word [ebx + 8]
    mov esp, dword [ebx + 12]
    cmp dword [ebx + 28], 0
    jz .cb16
    push dword 0x0202
    push dword USER_INT_SEL
    push dword DLL_CB_RET_OFF
    jmp .launch
.cb16:
    push word 0x0202
    push word USER_INT_SEL
    push word DLL_CB_RET_OFF
.launch:
    push dword [ebx + 4]
    push dword [ebx + 0]
    mov esi, dword [ebx + 16]
    mov edi, dword [ebx + 20]
    mov ax, word [ebx + 24]
    mov es, ax
    lea eax, [ebx + 32]
    mov dword [_DOS_DATA], eax
    mov ax, LOW_MEM_SEL
    mov ds, ax
    xor eax, eax
    mov fs, ax
    mov gs, ax
    xor ebp, ebp
    retf

_dos_cb_ret_32:
    mov ax, USER_DS
    mov ds, ax
    mov es, ax
    mov fs, ax
    mov gs, ax
    mov ss, ax
    mov esp, dword [_DOS_DATA]
    cld
    call _dos_cb_finish
    mov ebp, eax
    mov ax, LOW_MEM_SEL
    mov ss, ax
    mov esp, DPMI_TOGGLE_STACK_TOP
    ENTER_ROM_VM86 ROM_CB_RET_16_OFF

_dos_exc_entry_32:
    pushad
    cld
    call _dos_exc_build_frame
    popad
    lss esp, [ _EXC_CTX_DATA + 0x50 ]
    mov es, word [ _EXC_CTX_DATA + 0x58 ]
    mov fs, word [ _EXC_CTX_DATA + 0x5A ]
    mov gs, word [ _EXC_CTX_DATA + 0x5C ]
    mov ds, word [ _EXC_CTX_DATA + 0x56 ]
    retf

_dos_exc_ret_v09_32:
    push eax
    o16 push ds
    mov ax, USER_DS
    mov ds, ax
    mov dword [_EXC_CTX_DATA + 0x3C], 0
    jmp near _dos_exc_ret_common

_dos_exc_ret_v10_32:
    push eax
    o16 push ds
    mov ax, USER_DS
    mov ds, ax
    mov dword [_EXC_CTX_DATA + 0x3C], 1
    jmp near _dos_exc_ret_common

_dos_exc_ret_common:
    pop ax
    mov word [_EXC_CTX_DATA + 0x40], ax
    pop eax
    mov dword [_EXC_CTX_DATA + 0x44], eax
    mov word [_EXC_CTX_DATA + 0x48], es
    mov word [_EXC_CTX_DATA + 0x4A], gs
    mov dword [_EXC_CTX_DATA + 0x4C], edx
    mov dword [_EXC_CTX_DATA + 0x50], ecx
    mov dword [_EXC_CTX_DATA + 0x54], ebx
    mov ax, ss
    movzx eax, ax
    mov edx, esp
    mov cx, USER_DS
    mov es, cx
    mov gs, cx
    mov ss, cx
    mov esp, dword [_DOS_DATA]
    pushad
    cld
    push edx
    push eax
    call _dos_exc_parse_return
    add esp, 8
    popad
    mov edx, dword [_EXC_CTX_DATA + 0x4C]
    mov ecx, dword [_EXC_CTX_DATA + 0x50]
    xor ebx, ebx
    mov eax, SYS_SIGRETURN
    int3

; ============================================================================
; Ring-3 direct exception entry (`UserTrapConfig::handler32`)
;
; Ring 0 writes the client's `Regs` in arch's regs page (`//arch-abi:regs_page`),
; sets `ESP` there, `EAX = vector`, flat `USER_CS`/`USER_DS`. Field offsets
; come from the generated `regs_frame.inc`.
; ============================================================================
%define TF_BASE     (_arch_regs_page + 4096 - REGS_FRAME_STACK_SIZE)
%define TF_GS       REGS_GS
%define TF_FS       REGS_FS
%define TF_ES       REGS_ES
%define TF_DS       REGS_DS
%define TF_EDI      REGS_RDI
%define TF_ESI      REGS_RSI
%define TF_EBP      REGS_RBP
%define TF_EBX      REGS_RBX
%define TF_EDX      REGS_RDX
%define TF_ECX      REGS_RCX
%define TF_EAX      REGS_RAX
%define TF_VEC      REGS_INT_NUM
%define TF_ERR      REGS_ERR_CODE
%define TF_EIP      REGS_RIP
%define TF_CS       REGS_CS
%define TF_FL       REGS_RFLAGS
%define TF_ESP      REGS_RSP
%define TF_SS       REGS_SS
%define TF_VIF      (1 << 19)
%define TF_VIP      (1 << 20)
%define TF_TF       (1 << 8)
%define TF_NT       (1 << 14)
%define TF_RF       (1 << 16)
%define TF_VM       (1 << 17)

_dos_trap_entry:
    cmp eax, 13
    jne .dispatch
    mov edx, dword [TF_BASE + TF_FL]
    test edx, TF_TF | TF_VM
    jnz .dispatch
    mov ecx, dword [TF_BASE + TF_ERR]
    test ecx, ecx
    jz .check_fast_cli_sti

    ; Protected-mode `INT n` fast path (`err_code = (n << 3) | 2`): stays on
    ; the regs page without entering Rust `dos_gp_run` / `pm_softint`.
    mov eax, ecx
    and eax, 3
    cmp eax, 2
    jne .slow_gp
    cmp ecx, 256 * 8 + 2
    jae .slow_gp
    cmp byte [DOS_RUNTIME_VA + DOS_RT_IRQ_DEFERRED_OFF], 0
    jne .slow_gp
    mov edx, dword [TF_BASE + TF_CS]
    cmp edx, USER_CS
    je .slow_gp
    cmp edx, USER_INT_SEL
    je .slow_gp
    lar eax, edx
    jnz .slow_gp
    test eax, 0x00008000            ; Present
    jz .slow_gp
    test eax, 0x00000200            ; Readable code segment
    jz .slow_gp
    mov esi, dword [TF_BASE + TF_EIP]
    test eax, 0x00400000            ; CS.D (32-bit default)
    jnz .si_cs32
    and esi, 0xFFFF
.si_cs32:
    lsl edi, edx
    cmp esi, edi
    jae .slow_gp
    mov es, dx
    cmp byte [es:esi], 0xCD         ; 2-byte `INT imm8`
    jne .slow_gp_es
    add esi, 2
    test eax, 0x00400000
    jnz .si_ret_ok
    and esi, 0xFFFF
.si_ret_ok:
    mov edx, dword [TF_BASE + TF_SS]
    lar eax, edx
    jnz .slow_gp_es
    test eax, 0x00008000            ; Present
    jz .slow_gp_es
    test eax, 0x00000800            ; Must be data segment
    jnz .slow_gp_es
    test eax, 0x00000200            ; Writable
    jz .slow_gp_es
    test eax, 0x00000400            ; Expand-down -> Rust fallback
    jnz .slow_gp_es
    mov edi, dword [TF_BASE + TF_ESP]
    test eax, 0x00400000            ; SS.B (32-bit SP)
    jnz .si_ss32
    and edi, 0xFFFF
.si_ss32:
    cmp edi, 12
    jb .slow_gp_es
    sub edi, 12
    lsl ebx, edx
    lea edx, [edi + 11]
    cmp edx, ebx
    ja .slow_gp_es
    mov es, word [TF_BASE + TF_SS]
    mov dword [es:edi], esi
    mov edx, dword [TF_BASE + TF_CS]
    and edx, 0xFFFF
    mov dword [es:edi + 4], edx
    mov edx, dword [TF_BASE + TF_FL]
    and edx, ~(TF_VIF | TF_VIP | 0x3000)
    or edx, 0x1200                  ; IF=1, IOPL=1
    mov dword [es:edi + 8], edx
    push ds
    pop es
    test eax, 0x00400000
    jnz .si_put_esp32
    mov word [TF_BASE + TF_ESP], di
    jmp .si_esp_done
.si_put_esp32:
    mov dword [TF_BASE + TF_ESP], edi
.si_esp_done:
    mov dword [TF_BASE + TF_CS], USER_INT_SEL
    and ecx, ~7                     ; (n << 3) | 2 -> n * 8
    mov dword [TF_BASE + TF_EIP], ecx
    and dword [TF_BASE + TF_FL], ~(TF_TF | TF_NT | TF_RF)
    jmp _arch_regs_resume32

.slow_gp_es:
    push ds
    pop es
    jmp .slow_gp

.check_fast_cli_sti:
    ; Strict-mode protected-mode CLI/STI fast path (stays on the regs page).
    cmp dword [_DOS_GP_PASSTHROUGH], 0
    jne .slow_gp
    mov edx, dword [TF_BASE + TF_CS]
    cmp edx, USER_CS
    je .slow_gp
    cmp edx, USER_INT_SEL
    je .slow_gp
    mov esi, dword [TF_BASE + TF_EIP]
    mov es, dx
    mov al, byte [es:esi]
    push ds
    pop es
    xor ecx, ecx
    cmp al, 0xFA
    je .fast_cli
    cmp al, 0xFB
    je .fast_sti
    jmp .slow_gp

.fast_sti:
    ; A latched IRQ (VIP) is delivered before the STI retires: the slow path.
    test dword [_DOS_VCPU], TF_VIP
    jnz .slow_gp
    or dword [_DOS_VCPU], TF_VIF
    inc ecx
    jmp .fast_resume

.fast_cli:
    and dword [_DOS_VCPU], ~TF_VIF
    inc ecx

.fast_resume:
    add dword [TF_BASE + TF_EIP], ecx
    jmp _arch_regs_resume32

.slow_gp:
    mov eax, 13
    jmp .dispatch

.dispatch:
    ; Flat DOS.DLL runtime faults (non-#DB, non-#PF) decline to kernel instead
    ; of running DOS client exception handlers. A #PF from anywhere may be an
    ; emulated device window (dos_pf_run).
    cmp eax, 1
    je .client_exc
    cmp eax, 14
    je .client_exc
    test dword [TF_BASE + TF_FL], TF_VM
    jnz .client_exc
    mov edx, dword [TF_BASE + TF_CS]
    cmp edx, USER_CS
    je .unhandled
    cmp edx, USER_INT_SEL
    je .unhandled

.client_exc:
    cmp eax, 32
    jae .unhandled
    mov edx, dword [_DOS_EXC_TABLE + eax * 4]
    test edx, edx
    jz .unhandled
    mov esp, _PF_STACK + 16384
    cld
    jmp edx

.unhandled:
    mov esp, _PF_STACK + 16384
    cld
    jmp _dos_unhandled_trap
