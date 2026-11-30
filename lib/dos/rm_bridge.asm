; 16-bit real-mode / VM86 bridge linked directly into BIOS.ROM at F000:B800.
;
; Assembled with Open Watcom WASM (`wasm -q -3`) and linked alongside bios_rom.c
; into a single 64 KiB BIOS.ROM image — no Rust `.code16` naked_asm! needed.
;
; Fixed entry points (matched by lib/dos/abi.rs):
;   0B800h: rm_retf16        - 16-bit RETF for DPMI 0305h (RM / PM16)
;   0B804h: rm_toggle_vm86   - symmetric PM16 <-> VM86 flip (INT DFh; RETD)
;   0B808h: rm_raw_pm_to_rm  - DPMI 0306h raw PM -> RM switch
;   0B840h: rm_raw_rm_to_pm  - DPMI 0306h raw RM -> PM switch
;   0B880h: rm_call_16       - DPMI 0300h/0301h/0302h RM call bridge
;   0B970h: rm_vm86_xms      - XMS 3.0 FAR CALL -> DOS.DLL
;   0B978h: rm_vm86_int67    - EMS INT 67h -> DOS.DLL
;   0B980h: rm_vm86_int21    - DOS INT 21h -> DOS.DLL
;   0B988h: rm_vm86_int2f    - DOS INT 2Fh -> DOS.DLL
;   0B990h: rm_from_dll_16   - return trampoline from DOS.DLL -> VM86

.386p

LOW_MEM_SEL           EQU 002Fh
USER_INT_SEL          EQU 003Fh
DLL_RAW_RM_TO_PM_OFF  EQU 0840h
DLL_RM_CALL_DONE_OFF  EQU 0848h
DLL_VM86_ENTRY_OFF    EQU 0850h
DLL_CB_ENTRY_OFF      EQU 0860h
DPMI_JMP_OFF          EQU 0D06h
DPMI_ACTIVE_FRAME     EQU 0D0Ch
DPMI_TOGGLE_STACK_TOP EQU 0D30h

RMBRIDGE SEGMENT USE16 'RMBRIDGE'
ASSUME CS:RMBRIDGE

    ORG 0B800h
rm_retf16:
    retf

    ORG 0B804h
rm_toggle_vm86:
    int 0DFh
    ret

    ORG 0B808h
rm_raw_pm_to_rm:
    ror eax, 16
    mov ax, LOW_MEM_SEL
    mov ss, ax
    mov esp, DPMI_TOGGLE_STACK_TOP
    ror eax, 16
    mov word ptr ss:[DPMI_JMP_OFF], di
    mov word ptr ss:[DPMI_JMP_OFF + 2], si
    call rm_toggle_vm86
    mov ds, ax
    mov es, cx
    mov ss, dx
    mov sp, bx
    db  65h, 0FFh, 2Eh     ; jmp far gs:[DPMI_JMP_OFF]
    dw  DPMI_JMP_OFF

    ORG 0B840h
rm_raw_rm_to_pm:
    ror eax, 16
    xor ax, ax
    mov ss, ax
    mov sp, DPMI_TOGGLE_STACK_TOP
    ror eax, 16
    call rm_toggle_vm86
    db  0EAh               ; jmp far USER_INT_SEL:DLL_RAW_RM_TO_PM_OFF
    dw  DLL_RAW_RM_TO_PM_OFF
    dw  USER_INT_SEL

    ORG 0B880h
rm_call_16:
    call rm_toggle_vm86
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
    call rm_toggle_vm86
    db  0EAh               ; jmp far USER_INT_SEL:DLL_RM_CALL_DONE_OFF
    dw  DLL_RM_CALL_DONE_OFF
    dw  USER_INT_SEL

    ORG 0B950h
rm_vm86_int25_26:
    mov ah, 02h            ; address mark not found
    push bp
    mov bp, sp
    or word ptr [bp + 6], 1 ; CF=1 in IRET flags
    pop bp
    iret

    ORG 0B960h
rm_vm86_int29:
    db  66h, 6Ah, 29h      ; push dword 29h (FAST_CON_OUT)
    jmp short rm_to_dll_16

    ORG 0B968h
rm_vm86_dpmi_enter:
    db  66h, 6Ah, 0FDh     ; push dword 0FDh (DPMI entry)
    jmp short rm_to_dll_16

    ORG 0B970h
rm_vm86_xms:
    db  66h, 6Ah, 0FEh     ; push dword 0FEh
    jmp short rm_to_dll_16

    ORG 0B978h
rm_vm86_int67:
    db  66h, 6Ah, 67h      ; push dword 67h
    jmp short rm_to_dll_16

    ORG 0B980h
rm_vm86_int21:
    jmp i21_fast

    ORG 0B988h
rm_vm86_int2f:
    jmp i2f_fast

    ORG 0B990h
rm_from_dll_16:
    call rm_toggle_vm86
    mov ss, dx
    mov sp, bx
    push ds
    xor dx, dx
    mov ds, dx
    mov byte ptr ds:[177Ch], 0       ; leaving DOS.DLL
    pop ds
    test ax, ax
    jz  short fd_iret
    cmp ax, 1
    je  short fd_retf
    mov bp, sp
    mov word ptr ss:[bp + 40], ax
    pop gs
    pop fs
    pop es
    pop ds
    popad
    ret 2
fd_iret:
    pop gs
    pop fs
    pop es
    pop ds
    popad
    add sp, 4
    iret
fd_retf:
    pop gs
    pop fs
    pop es
    pop ds
    popad
    add sp, 4
    retf

rm_to_dll_16:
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
    call rm_toggle_vm86
    db  0EAh               ; jmp far USER_INT_SEL:DLL_VM86_ENTRY_OFF
    dw  DLL_VM86_ENTRY_OFF
    dw  USER_INT_SEL

; ── DPMI 0303h/0304h Real-Mode Callback stubs (16 slots x 8 bytes) ──────────
CB_STUB MACRO idx
    ORG 0BA00h + (idx * 8)
    pushf
    db  66h, 6Ah, idx      ; push dword idx
    jmp rm_cb_to_dll_16
ENDM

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
; Entered in PM16 (ROM_SEL:0BA80h) with DS = ES = SS = LOW_MEM_SEL,
; SP = DPMI_TOGGLE_STACK_TOP, BP = LowMem offset of updated 50-byte RmCallStruct.
    ORG 0BA80h
rm_cb_ret_16:
    call rm_toggle_vm86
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
    call rm_toggle_vm86
    db  0EAh               ; jmp far USER_INT_SEL:DLL_CB_ENTRY_OFF
    dw  DLL_CB_ENTRY_OFF
    dw  USER_INT_SEL

; ── Guest-local VM86 INT 10h fast path (AH=01h/02h/03h/0Fh) ────────────────
; Eliminates kernel traps for idle cursor get/set and video-mode queries.
; All other subfunctions (and actual active cursor moves/shape changes)
; tail-jump to 0FE80h (ROM_VEC_OFF + 10h) with all registers & stack intact.
    ORG 0BB00h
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
    db  0EAh               ; jmp far 0F000h:0FE80h (ROM_VEC_OFF + 10h)
    dw  0FE80h
    dw  0F000h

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

; ── Guest-local VM86 INT 2Fh fast path (zero INT 0xDF traps for idle/no-op) ─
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
    db  66h, 6Ah, 2Fh      ; push dword 2Fh
    jmp rm_to_dll_16

; ── Guest-local VM86 INT 21h fast path (AH=0Bh stdin status, AH=2Ch time) ───
i21_fast:
    cmp ah, 0Bh
    je  short i21_stdin_status
    cmp ah, 2Ch
    je  short i21_get_time
    db  66h, 6Ah, 21h      ; push dword 21h
    jmp rm_to_dll_16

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

; ── Boot handoff from Ring-3 DOS.DLL (PM16) -> initial VM86 DOS program ────
; Entered at ROM_SEL:0BC40h with DS = ES = SS = LOW_MEM_SEL,
; SP = DPMI_TOGGLE_STACK_TOP, AX = psp_seg, DX = ss, BX = sp, SI = cs, DI = ip.
    ORG 0BC40h
rm_boot_enter_16:
    call rm_toggle_vm86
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

; ── Ring-3 IPX entry points & real-mode ESR trampoline ───────────────────────
    ORG 0BC80h
rm_vm86_int7a:
    db  66h, 6Ah, 7Ah      ; push dword 7Ah (INT 7Ah)
    jmp rm_to_dll_16

    ORG 0BC88h
rm_vm86_ipx_far:
    db  66h, 6Ah, 0FCh     ; push dword 0FCh (CALL FAR [ipx_driver])
    jmp rm_to_dll_16

    ORG 0BC90h
rm_ipx_esr_iret:
    call rm_ipx_run_esr
    iret

    ORG 0BC98h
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
    ORG 0BCD0h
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
    call word ptr cs:[0B70Eh]        ; call bios_int08 (tick + EOI + INT 1Ch)
    db  66h, 6Ah, 0FBh               ; push dword 0FBh (IPX background poll + ESR)
    jmp rm_to_dll_16
i08_no_ipx:
    pop ax
    pop ds
    jmp word ptr cs:[0B70Eh]         ; jump to bios_int08 in BIOS.ROM

; ── VM86 trap-handler resume via TOGGLE_VM86_VECTOR (INT 0DFh) ────────────────
; Entered in PM16 (ROM_SEL:0BD20h) after DOS.DLL fills LOWMEM_VM86_RESUME_ADDR (1780h):
;   +00h..+18h: EAX, EBX, ECX, EDX, ESI, EDI, EBP (7 dwords)
;   +1Ch: SP (u16), +1Eh: SS (u16), +20h: IP (u16), +22h: CS (u16), +24h: FLAGS (u16)
;   +26h: DS (u16), +28h: ES (u16), +2Ah: FS (u16), +2Ch: GS (u16)
    ORG 0BD20h
rm_resume_vm86:
    mov ax, LOW_MEM_SEL
    mov ss, ax
    mov esp, DPMI_TOGGLE_STACK_TOP
    int 0DFh                         ; PM16 -> VM86 (CS=F000h, SS=DS=ES=FS=GS=0)
    lss sp, dword ptr ds:[179Ch]     ; switch to guest SS:SP
    push word ptr ds:[17A4h]         ; guest FLAGS (IF = VIF)
    push word ptr ds:[17A2h]         ; guest CS
    push word ptr ds:[17A0h]         ; guest IP
    mov es, word ptr ds:[17A8h]
    mov fs, word ptr ds:[17AAh]
    mov gs, word ptr ds:[17ACh]
    mov eax, dword ptr ds:[1780h]
    mov ebx, dword ptr ds:[1784h]
    mov ecx, dword ptr ds:[1788h]
    mov edx, dword ptr ds:[178Ch]
    mov esi, dword ptr ds:[1790h]
    mov edi, dword ptr ds:[1794h]
    mov ebp, dword ptr ds:[1798h]
    mov ds, word ptr ds:[17A6h]
    iret

; ── Default PIC EOI stubs for unhooked real-mode IRQ2-7 (0Ah-0Fh) & IRQ8-15 (70h-77h) ─
    ORG 0BD80h
rm_eoi_master:
    push ax
    mov al, 20h
    out 20h, al
    pop ax
    iret

    ORG 0BD90h
rm_eoi_slave:
    push ax
    mov al, 20h
    out 0A0h, al
    out 20h, al
    pop ax
    iret

RMBRIDGE ENDS
END
