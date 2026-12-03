; 32-bit protected-mode trampolines linked into BIOS.ROM (0xF0000..0xFFFFF).
;
; Assembled with Open Watcom WASM (`wasm -q -3`) in a USE32 code segment and
; executed via flat 32-bit USER_CS (0x23, base 0, limit 4 GiB).

.386p

USER_DS               EQU 002Bh
DLL_VBE_PM_RUST_ADDR  EQU 0BF000E00h

_TEXT32 SEGMENT DWORD PUBLIC USE32 'CODE'
ASSUME CS:_TEXT32

PUBLIC pm_vbe_entry

; Direct 32-bit far-call entry for VBE 2.0 4F0Ah PM interface (4F05h/4F07h/4F09h).
; Saves all GPRs + segment registers, switches DS/ES to USER_DS, invokes
; DOS.DLL's `vbe_pm_rust(&mut VbePmFrame)`, restores registers, and `retf`s.
pm_vbe_entry:
    pushad
    push ds
    push es
    push fs
    push gs
    mov ax, USER_DS
    mov ds, ax
    mov es, ax
    mov ecx, esp
    mov dx, ss
    movzx edx, dx
    lar eax, edx
    test eax, 00400000h
    jnz short @f
    movzx ecx, cx
@@:
    push ecx
    mov eax, DLL_VBE_PM_RUST_ADDR
    call eax
    add esp, 4
    pop gs
    pop fs
    pop es
    pop ds
    popad
    retf

_TEXT32 ENDS

END
