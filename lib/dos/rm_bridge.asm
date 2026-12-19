; 16-bit real-mode / VM86 bridge linked directly into BIOS.ROM `_TEXT` (0xF000).
;
; Assembled with Open Watcom WASM (`wasm -q -3`) and linked alongside bios_rom.c
; into a single 64 KiB BIOS.ROM image. All entry points are exported by symbol
; name via wlink's `.map` file (generated into `bios_syms.rs`) — zero manual ORGs.

.386p

USER_INT_SEL          EQU 003Fh
DLL_RAW_RM_TO_PM_OFF  EQU 0840h
DLL_RM_CALL_DONE_OFF  EQU 0848h
DLL_VM86_ENTRY_OFF    EQU 0850h
DLL_CB_ENTRY_OFF      EQU 0860h
DPMI_ACTIVE_FRAME     EQU 0D0Ch
DPMI_RAW_PM_SS        EQU 0D0Eh
DPMI_TOGGLE_STACK_TOP EQU 0D30h

_TEXT SEGMENT BYTE PUBLIC USE16 'CODE'
ASSUME CS:_TEXT

EXTRN bios_int08_:NEAR

PUBLIC rm_retf16, rm_to_pm16, rm_raw_rm_to_pm
PUBLIC rm_call_16, rm_vm86_int25_26, rm_vm86_int29, rm_vm86_dpmi_enter
PUBLIC rm_vm86_xms, rm_vm86_int67, rm_vm86_int20, rm_vm86_int21, rm_vm86_int27, rm_vm86_int2f
PUBLIC rm_from_dll_16, rm_cb_base, rm_cb_ret_16, rm_vm86_int10
PUBLIC rm_boot_enter_16, rm_country_upcase, rm_vm86_int13, rm_vm86_int14, rm_vm86_int15, rm_vm86_int1a, rm_vm86_int7a, rm_vm86_ipx_far
PUBLIC rm_ipx_esr_iret, rm_ipx_esr_retf, rm_vm86_int08
PUBLIC rm_bridge_end, rm_eoi_master, rm_eoi_slave
PUBLIC rm_vbe_window

rm_retf16:
    retf

; VM86 -> PM16: DOS.DLL recognises this `int3` (CS:IP = F000:rm_to_pm16+1)
; and resumes at the `ret` in ROM_SEL with flat data segments. The way into
; VM86 is DOS.DLL's frame resume: the PM16 -> VM86 entries below
; (rm_call_16, rm_from_dll_16, rm_cb_ret_16, rm_boot_enter_16) start in VM86.
rm_to_pm16:
    int 3
    ret

rm_raw_rm_to_pm:
    ror eax, 16
    xor ax, ax
    mov ss, ax
    mov sp, DPMI_TOGGLE_STACK_TOP
    mov word ptr ss:[DPMI_RAW_PM_SS], ax
    ror eax, 16
    call rm_to_pm16
    db  0EAh               ; jmp far USER_INT_SEL:DLL_RAW_RM_TO_PM_OFF
    dw  DLL_RAW_RM_TO_PM_OFF
    dw  USER_INT_SEL

rm_call_16:
    mov bp, sp
    ; Save the caller's virtual IF (bit 9 of VM86 PUSHF under VME/monitor)
    ; so rm_call_ret_16 restores it before toggling back to PM. Strip TF
    ; (bit 8) so a kernel-projected TF_LEARNING bit never leaks into VM86.
    pushf
    pop ax
    and ax, 0FEFFh
    mov word ptr ds:[bp + 4Ah], ax
    cmp word ptr ds:[bp + 30h], 0
    je  short rc_use_cur_ss
    mov ss, word ptr ds:[bp + 30h]
    mov sp, word ptr ds:[bp + 2Eh]
rc_use_cur_ss:
    cmp byte ptr ds:[bp + 38h], 0
    jnz short rc_is_retf
    push word ptr ds:[bp + 20h]
rc_is_retf:
    push cs
    push offset rm_call_ret_16
    push word ptr ds:[bp + 36h]
    push word ptr ds:[bp + 34h]
    push word ptr ds:[bp + 32h]
    mov es, word ptr ds:[bp + 22h]
    mov fs, word ptr ds:[bp + 26h]
    mov gs, word ptr ds:[bp + 28h]
    mov eax, dword ptr ds:[bp + 1Ch]
    mov ecx, dword ptr ds:[bp + 18h]
    mov edx, dword ptr ds:[bp + 14h]
    mov ebx, dword ptr ds:[bp + 10h]
    mov esi, dword ptr ds:[bp + 04h]
    mov edi, dword ptr ds:[bp + 00h]
    push word ptr ds:[bp + 24h]
    mov ebp, dword ptr ds:[bp + 08h]
    pop ds
    iret

rm_call_ret_16:
    pushf
    push ds
    push ebp
    xor bp, bp
    mov ds, bp
    mov bp, word ptr ds:[DPMI_ACTIVE_FRAME]
    mov dword ptr ds:[bp + 00h], edi
    mov dword ptr ds:[bp + 04h], esi
    mov dword ptr ds:[bp + 10h], ebx
    mov dword ptr ds:[bp + 14h], edx
    mov dword ptr ds:[bp + 18h], ecx
    mov dword ptr ds:[bp + 1Ch], eax
    mov word ptr ds:[bp + 22h], es
    mov word ptr ds:[bp + 26h], fs
    mov word ptr ds:[bp + 28h], gs
    pop dword ptr ds:[bp + 08h]
    pop word ptr ds:[bp + 24h]
    pop word ptr ds:[bp + 20h]
    xor ax, ax
    mov ss, ax
    mov sp, bp
    ; Restore the PM caller's virtual IF before toggling back to PM.
    push word ptr ds:[bp + 4Ah]
    popf
    call rm_to_pm16
    db  0EAh               ; jmp far USER_INT_SEL:DLL_RM_CALL_DONE_OFF
    dw  DLL_RM_CALL_DONE_OFF
    dw  USER_INT_SEL

rm_vm86_int25_26:
    mov ah, 02h            ; address mark not found
    push bp
    mov bp, sp
    or word ptr [bp + 6], 1 ; CF=1 in IRET flags
    pop bp
    iret

TO_DLL_16 MACRO vec
    push ds
    push 0
    pop ds
    mov word ptr ds:[17B6h], vec
    jmp rm_to_dll_16
ENDM

rm_vm86_int20:
    TO_DLL_16 20h

rm_vm86_int27:
    TO_DLL_16 27h

rm_vm86_int29:
    TO_DLL_16 29h

rm_vm86_dpmi_enter:
    TO_DLL_16 0FDh

rm_vm86_xms:
    TO_DLL_16 0FEh

rm_vm86_int67:
    TO_DLL_16 67h

rm_vm86_int21:
    jmp i21_fast

rm_vm86_int2f:
    jmp i2f_fast

rm_from_dll_16:
    mov sp, bx                       ; SS=0, SP = priv_sp (TrapFrame16)
    mov bp, sp
    mov es, word ptr ss:[bp + 52]    ; guest SS
    mov di, word ptr ss:[bp + 50]    ; guest SP (pointing at [IP, CS, FLAGS])
    mov dx, word ptr ss:[bp + 44]    ; IP
    mov word ptr es:[di + 0], dx
    mov dx, word ptr ss:[bp + 46]    ; CS
    mov word ptr es:[di + 2], dx
    cmp ax, 1
    je  short fd_no_flags
    mov dx, word ptr ss:[bp + 48]    ; FLAGS (for INT nn, not far call)
    mov word ptr es:[di + 4], dx
fd_no_flags:
    mov word ptr ss:[17B2h], di      ; guest SP
    mov word ptr ss:[17B4h], es      ; guest SS
    lea dx, [bp + 54]
    mov word ptr ss:[17B0h], dx      ; pop 54-byte private bridge frame
    cmp dx, 1A00h
    jne short fd_keep_indll
    mov byte ptr ss:[177Ch], 0       ; leaving outermost DOS.DLL
fd_keep_indll:
    test ax, ax
    jz  short fd_iret
    cmp ax, 1
    je  short fd_retf
    sub di, 2                        ; kernel fallback: push ROM target onto guest stack
    mov word ptr es:[di], ax
    mov word ptr ss:[17B2h], di
    pop gs
    pop fs
    pop es
    pop ds
    popad
    lss sp, dword ptr ss:[17B2h]
    ret
fd_iret:
    pop gs
    pop fs
    pop es
    pop ds
    popad
    lss sp, dword ptr ss:[17B2h]
    iret
fd_retf:
    pop gs
    pop fs
    pop es
    pop ds
    popad
    lss sp, dword ptr ss:[17B2h]
    retf

rm_to_dll_16:
    ; Entered via TO_DLL_16: DS = 0, ds:[17B6h] = vec (u16), all GPRs and
    ; ES/FS/GS untouched, guest stack: [sp+0]=guest_ds, [sp+2]=ip, [sp+4]=cs,
    ; [sp+6]=flags. Peak extra guest-stack usage is only 4 bytes (preserving
    ; adjacent MCB headers on 48-byte stacks like DASHC.PES).
    mov byte ptr ds:[177Ch], 1       ; entering DOS.DLL
    mov word ptr ds:[17B2h], ss      ; save guest SS
    mov word ptr ds:[17B4h], sp      ; save guest SP (at saved guest_ds)
    mov ss, word ptr ds:[17B8h]      ; SS = 0 (17B8h is always 0)
    mov sp, word ptr ds:[17B0h]      ; SP = current private bridge stack top
    sub sp, 14                       ; reserve [vec(4), ip, cs, flags, guest_sp, guest_ss]
    pushad                           ; all 8 GPRs saved unmodified
    mov bp, sp
    mov ax, word ptr ss:[17B6h]      ; vec
    mov word ptr ss:[bp + 32], ax    ; vector low
    mov word ptr ss:[bp + 34], 0     ; vector high
    mov bx, word ptr ss:[17B4h]      ; guest SP (pointing at [guest_ds, ip, cs, flags])
    mov ax, word ptr ss:[17B2h]      ; guest SS
    mov word ptr ss:[bp + 44], ax    ; guest_ss
    lea dx, [bx + 2]
    mov word ptr ss:[bp + 42], dx    ; guest_sp (pointing at [ip, cs, flags])
    mov ds, ax                       ; DS = guest SS
    mov ax, word ptr [bx + 2]        ; ip
    mov word ptr ss:[bp + 36], ax
    mov ax, word ptr [bx + 4]        ; cs
    mov word ptr ss:[bp + 38], ax
    mov ax, word ptr [bx + 6]        ; flags
    mov word ptr ss:[bp + 40], ax
    push word ptr [bx + 0]           ; [priv+6] = guest DS
    push es                          ; [priv+4] = guest ES
    push fs                          ; [priv+2] = guest FS
    push gs                          ; [priv+0] = guest GS
    mov word ptr ss:[17B0h], sp      ; publish new private stack top (re-entrant)
    mov bx, sp                       ; BX = priv_sp (linear address of TrapFrame16)
    xor ax, ax
    mov ds, ax
    mov sp, DPMI_TOGGLE_STACK_TOP
    call rm_to_pm16
    db  0EAh                         ; jmp far USER_INT_SEL:DLL_VM86_ENTRY_OFF
    dw  DLL_VM86_ENTRY_OFF
    dw  USER_INT_SEL

; ── DPMI 0303h/0304h Real-Mode Callback stubs (16 slots x 8 bytes) ──────────
CB_STUB MACRO idx
    pushf                  ; 1 B
    db  66h, 6Ah, idx      ; 3 B: push dword idx
    db  0E9h               ; 3 B: near jmp rel16 rm_cb_to_dll_16
    dw  offset rm_cb_to_dll_16 - ($ + 2)
    nop                    ; 1 B -> exact 8-byte stride
ENDM

rm_cb_base:
    CB_STUB 0
    CB_STUB 1
    CB_STUB 2
    CB_STUB 3
    CB_STUB 4
    CB_STUB 5
    CB_STUB 6
    CB_STUB 7
    CB_STUB 8
    CB_STUB 9
    CB_STUB 10
    CB_STUB 11
    CB_STUB 12
    CB_STUB 13
    CB_STUB 14
    CB_STUB 15

; Return trampoline from PM callback -> VM86 caller.
; Entered in VM86 (F000:rm_cb_ret_16) with DS = ES = SS = 0,
; SP = DPMI_TOGGLE_STACK_TOP, BP = LowMem offset of updated 50-byte RmCallStruct.
rm_cb_ret_16:
    cmp word ptr ds:[17B0h], 1A00h
    jne short cbr_keep_indll
    mov byte ptr ds:[177Ch], 0
cbr_keep_indll:
    mov ss, word ptr ds:[bp + 30h]
    mov sp, word ptr ds:[bp + 2Eh]
    push word ptr ds:[bp + 20h]      ; updated RM FLAGS
    push word ptr ds:[bp + 2Ch]      ; updated RM CS
    push word ptr ds:[bp + 2Ah]      ; updated RM IP
    mov es, word ptr ds:[bp + 22h]
    mov fs, word ptr ds:[bp + 26h]
    mov gs, word ptr ds:[bp + 28h]
    mov eax, dword ptr ds:[bp + 1Ch]
    mov ecx, dword ptr ds:[bp + 18h]
    mov edx, dword ptr ds:[bp + 14h]
    mov ebx, dword ptr ds:[bp + 10h]
    mov esi, dword ptr ds:[bp + 04h]
    mov edi, dword ptr ds:[bp + 00h]
    push word ptr ds:[bp + 24h]      ; updated RM DS
    mov ebp, dword ptr ds:[bp + 08h]
    pop ds
    iret

rm_cb_to_dll_16:
    pushad
    push ds
    push es
    push fs
    push gs
    mov dx, ss
    mov bx, sp
    xor ax, ax
    mov ds, ax
    mov byte ptr ds:[177Ch], 1       ; entering DOS.DLL
    mov ss, ax
    mov sp, DPMI_TOGGLE_STACK_TOP
    call rm_to_pm16
    db  0EAh               ; jmp far USER_INT_SEL:DLL_CB_ENTRY_OFF
    dw  DLL_CB_ENTRY_OFF
    dw  USER_INT_SEL

; ── Guest-local VM86 INT 10h fast path (AH=01h/02h/03h/0Fh) ────────────────
; Eliminates kernel traps for idle cursor get/set and video-mode queries.
; All other subfunctions (and actual active cursor moves/shape changes)
; tail-jump to 0FE80h (ROM_VEC_OFF + 10h) with all registers & stack intact.
; VBE WinFuncPtr: a far call with BH/BL/DX as for 4F05h (AX is clobbered,
; as VBE allows). Enter DOS.DLL's INT 10h service directly, not through a
; possibly hooked IVT entry.
rm_vbe_window:
    mov ax, 4F05h
    pushf
    push cs
    call rm_vm86_int10
    retf

rm_vm86_int10:
    cmp ah, 03h
    je  short i10_get_cursor
    cmp ah, 01h
    je  short i10_set_shape
    cmp ah, 02h
    je  short i10_set_cursor
    cmp ah, 0Fh
    je  short i10_get_mode
i10_fallback:
    TO_DLL_16 10h

i10_get_cursor:
    push ds
    push bx
    mov bl, bh
    and bx, 7
    shl bx, 1
    xor dx, dx
    mov ds, dx
    mov dx, word ptr ds:[0450h + bx]
    mov cx, word ptr ds:[0460h]
    pop bx
    pop ds
    iret

i10_set_shape:
    push ds
    push ax
    xor ax, ax
    mov ds, ax
    cmp word ptr ds:[0460h], cx
    pop ax
    pop ds
    je  short i10_done
    jmp short i10_fallback

i10_set_cursor:
    push ds
    push bx
    mov bl, bh
    and bx, 7
    push ax
    xor ax, ax
    mov ds, ax
    cmp bl, byte ptr ds:[0462h]
    jne short i10_set_inactive
    shl bx, 1
    cmp word ptr ds:[0450h + bx], dx
    pop ax
    pop bx
    pop ds
    je  short i10_done
    jmp short i10_fallback
i10_set_inactive:
    shl bx, 1
    mov word ptr ds:[0450h + bx], dx
    pop ax
    pop bx
    pop ds
    iret

i10_get_mode:
    push ds
    xor ax, ax
    mov ds, ax
    mov al, byte ptr ds:[0449h]
    mov ah, byte ptr ds:[044Ah]
    mov bh, byte ptr ds:[0462h]
    pop ds
i10_done:
    iret

; ── Guest-local VM86 INT 2Fh fast path (no DOS.DLL round trip for idle/no-op) ─
i2f_fast:
    cmp ah, 15h
    je  short i2f_to_dll
    cmp ax, 1687h
    je  short i2f_to_dll
    cmp ax, 168Ah
    je  short i2f_to_dll
    cmp ax, 4300h
    je  short i2f_to_dll
    cmp ax, 4310h
    je  short i2f_to_dll
    cmp ax, 7A00h
    je  short i2f_to_dll
    iret
i2f_to_dll:
    TO_DLL_16 2Fh

; ── Guest-local VM86 INT 21h fast path (AH=0Bh stdin status, AH=2Ch time) ───
i21_fast:
    cmp ah, 0Bh
    je  short i21_stdin_status
    cmp ah, 2Ch
    je  short i21_get_time
    TO_DLL_16 21h

i21_stdin_status:
    push ds
    push bx
    xor bx, bx
    mov ds, bx
    cmp byte ptr ds:[0D0Eh], 0
    jne short i21_has_key
    mov bx, word ptr ds:[041Ah]
    cmp bx, word ptr ds:[041Ch]
    jne short i21_has_key
    xor al, al
    pop bx
    pop ds
    iret
i21_has_key:
    mov al, 0FFh
    pop bx
    pop ds
    iret

i21_get_time:
    push ds
    push eax
    push ebx
    xor ax, ax
    mov ds, ax
    mov eax, dword ptr ds:[046Ch]
    mov ebx, 6553600
    mul ebx                ; edx:eax = ticks * 6553600
    mov ebx, 1193182
    div ebx                ; eax = total_centis
    xor edx, edx
    mov ebx, 100
    div ebx                ; eax = total_secs, dl = centis
    mov bl, dl             ; bl = centis
    xor edx, edx
    mov ecx, 60
    div ecx                ; eax = total_mins, dl = sec
    mov bh, dl             ; bh = sec
    xor edx, edx
    div ecx                ; eax = total_hours, dl = min
    mov cl, dl             ; cl = min
    xor edx, edx
    mov ch, 24
    push cx
    movzx ecx, ch
    div ecx                ; dl = hour (0..23)
    pop cx
    mov ch, dl             ; ch = hour, cl = min
    mov dx, bx             ; dh = sec, dl = centis
    pop ebx
    pop eax
    pop ds
    iret

; ── Boot handoff from Ring-3 DOS.DLL -> initial VM86 DOS program ────────────
; Entered in VM86 at F000:rm_boot_enter_16 with DS = ES = SS = 0,
; SP = DPMI_TOGGLE_STACK_TOP, AX = psp_seg, DX = ss, BX = sp, SI = cs, DI = ip.
rm_boot_enter_16:
    mov ss, dx
    mov sp, bx
    push 0202h             ; IF=1
    push si                ; initial CS
    push di                ; initial IP
    mov ds, ax             ; psp_seg
    mov es, ax             ; psp_seg
    xor ax, ax
    mov fs, ax
    mov gs, ax
    xor bx, bx
    xor cx, cx
    xor dx, dx
    xor si, si
    xor di, di
    xor bp, bp
    iret

; ── Ring-3 DOS Country Upcase (CALL FAR: AL -> AL) ──────────────────────────
rm_country_upcase:
    cmp al, 'a'
    jb  rm_upcase_done
    cmp al, 'z'
    ja  rm_upcase_hi
    sub al, 20h
    retf
rm_upcase_hi:
    cmp al, 80h
    jb  rm_upcase_done
    TO_DLL_16 0FAh
rm_upcase_done:
    retf

; ── Ring-3 BIOS Disk (INT 13h), COM1 (INT 14h), System (INT 15h), Clock (INT 1Ah)
rm_vm86_int13:
    TO_DLL_16 13h

rm_vm86_int14:
    TO_DLL_16 14h

rm_vm86_int15:
    TO_DLL_16 15h

rm_vm86_int1a:
    cmp ah, 00h
    je  rm_int1a_get_ticks
    cmp ah, 01h
    je  rm_int1a_set_ticks
    TO_DLL_16 1Ah
rm_int1a_get_ticks:
    push ds
    xor ax, ax
    mov ds, ax
    mov dx, word ptr ds:[046Ch]
    mov cx, word ptr ds:[046Eh]
    pop ds
    xor al, al
    iret
rm_int1a_set_ticks:
    push ds
    push ax
    xor ax, ax
    mov ds, ax
    mov word ptr ds:[046Ch], dx
    mov word ptr ds:[046Eh], cx
    pop ax
    pop ds
    iret

; ── Ring-3 IPX entry points & real-mode ESR trampoline ───────────────────────
rm_vm86_int7a:
    TO_DLL_16 7Ah

rm_vm86_ipx_far:
    TO_DLL_16 0FCh

rm_ipx_esr_iret:
    call rm_ipx_run_esr
    iret

rm_ipx_esr_retf:
    call rm_ipx_run_esr
    retf

rm_ipx_run_esr:
    pusha
    push ds
    push es
    xor ax, ax
    mov ds, ax
    mov byte ptr ds:[177Ah], 1       ; in_esr = 1
    mov byte ptr ds:[1779h], 0       ; clear pending
    mov si, word ptr ds:[1774h]      ; ecb_off
    mov es, word ptr ds:[1776h]      ; ecb_seg
    mov al, byte ptr ds:[1778h]      ; 00h = event, FFh = packet
    db  0FFh, 1Eh                    ; call far m16:16 ds:[1770h]
    dw  1770h
    xor ax, ax
    mov ds, ax
    mov byte ptr ds:[177Ah], 0       ; in_esr = 0
    pop es
    pop ds
    popa
    ret

; ── Timer tick (INT 08h) wrapper: zero-cost when IPX inactive; polls Ring-3 IPX when active ─
rm_vm86_int08:
    push ds
    push ax
    xor ax, ax
    mov ds, ax
    cmp byte ptr ds:[177Bh], 0       ; ipx_active?
    je  short i08_no_ipx
    cmp byte ptr ds:[177Ch], 0       ; already inside DOS.DLL?
    jne short i08_no_ipx
    pop ax
    pop ds
    pushf
    push cs
    call bios_int08_                 ; call bios_int08 (tick + EOI + INT 1Ch)
    TO_DLL_16 0FBh                   ; IPX background poll + ESR
i08_no_ipx:
    pop ax
    pop ds
    jmp bios_int08_                  ; jump to bios_int08 in BIOS.ROM

; End of the bridge trampolines (the kernel defers virtual IRQs inside them).
rm_bridge_end:

; ── Default PIC EOI stubs for unhooked real-mode IRQ2-7 (0Ah-0Fh) & IRQ8-15 (70h-77h) ─
rm_eoi_master:
    push ax
    mov al, 20h
    out 20h, al
    pop ax
    iret

rm_eoi_slave:
    push ax
    mov al, 20h
    out 0A0h, al
    out 20h, al
    pop ax
    iret

_TEXT ENDS

; ── 32-bit protected-mode trampolines (executed via flat USER_CS at 0xF0000+) ─
USER_DS              EQU 002Bh
DLL_VBE_PM_RUST_ADDR EQU 0BF001E00h
DLL_HEADER_DATA_ADDR EQU 0BF001F10h    ; DosDllHeader::data (abi.rs asserts the offset)

_TEXT32 SEGMENT PARA PUBLIC USE32 'CODE32'
ASSUME CS:_TEXT32

PUBLIC pm_vbe_entry

pm_vbe_entry:
    pushad
    push ds
    push es
    push fs
    push gs
    mov ax, ss
    mov ds, ax
    movzx edx, ax
    lar eax, edx
    test eax, 00400000h
    mov esi, esp
    mov ebx, esp
    jnz short @f
    movzx esi, si
@@:
    mov ax, USER_DS
    mov es, ax
    mov ebp, dword ptr es:[DLL_HEADER_DATA_ADDR]
    mov edi, dword ptr es:[ebp]
    sub edi, 60
    mov dword ptr es:[ebp], edi
    mov dword ptr es:[edi + 48], edx
    mov dword ptr es:[edi + 52], ebx
    mov dword ptr es:[edi + 56], esi
    cld
    mov ecx, 12
    rep movsd
    sub edi, 48
    mov ds, ax
    mov fs, ax
    mov gs, ax
    mov ss, ax
    mov esp, edi
    push esp
    mov eax, DLL_VBE_PM_RUST_ADDR
    call eax
    add esp, 4
    mov edx, dword ptr [esp + 48]
    mov ebx, dword ptr [esp + 52]
    mov edi, dword ptr [esp + 56]
    mov esi, esp
    mov es, dx
    cld
    mov ecx, 12
    rep movsd
    mov ebp, dword ptr ds:[DLL_HEADER_DATA_ADDR]
    lea eax, [esp + 60]
    mov dword ptr [ebp], eax
    mov ss, dx
    mov esp, ebx
    pop gs
    pop fs
    pop es
    pop ds
    popad
    retf

_TEXT32 ENDS

END
