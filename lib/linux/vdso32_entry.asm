; 32-bit Ring-3 Linux INT 0x80 runtime entry stubs.
;
; USER_INT_SEL is installed with base = vdso32_base + __linux32_vec_table,
; limit = 0x0FFF. When 32-bit Linux user code executes `int 0x80`, the CPU
; enters `vec_table + 0x400` in Ring-3 with [EIP, CS, EFLAGS] on the user stack.
;
; Slot 0x80 executes `jmp far dword [cs:0x800]`, jumping directly to flat
; USER_CS : (vdso32_base + linux_int80_entry) without clobbering any register
; or flag. All other slots execute `iretd`.

BITS 32

section .vec_table progbits alloc exec nowrite align=4096
global linux32_vec_table
linux32_vec_table:
%assign vec 0
%rep 256
    %if vec == 0x80
        jmp far dword [cs:0x800]
        times (8 - 7) db 0x90
    %else
        iretd
        times (8 - 1) db 0x90
    %endif
%assign vec vec + 1
%endrep

; Offset 0x800 inside .vec_table: 6-byte far pointer patched by kernel at load time
; (dd vdso32_base + linux_int80_entry; dw USER_CS).
global linux32_entry_far
linux32_entry_far:
    dd 0
    dw 0
    times (0x810 - 0x806) db 0

; Offset 0x810 inside .vec_table: 16-byte RDTSC clock calibration (epoch, multiplier)
; patched by kernel at load time so 32-bit INT 0x80 clock_gettime stays 100% Ring-3.
global linux32_clock_data
linux32_clock_data:
    dq 0        ; +0:  epoch (TSC ticks)
    dq 0        ; +8:  multiplier (0 = RDTSC disabled, fall back to SYS_LINUX_TIME)
    times (4096 - 0x820) db 0

section .text
extern linux_dispatch32

; ---------------------------------------------------------------------------
; Ring-3 32-bit INT 0x80 entry (running in flat USER_CS = 0x1B).
;
; Stack on entry: [user_eip, user_cs, user_eflags]
; Linux i386 syscall ABI:
;   eax = nr, ebx = a0, ecx = a1, edx = a2, esi = a3, edi = a4, ebp = a5
;   returns in eax, preserves all other GPRs.
; ---------------------------------------------------------------------------
align 16
global linux_int80_entry
linux_int80_entry:
    cld
    push ebp
    push edi
    push esi
    push edx
    push ecx
    push ebx
    push eax

    ; Pass pointer to [eax, ebx, ecx, edx, esi, edi, ebp] on the stack
    ; as the first cdecl argument to linux_dispatch32(frame: *mut SyscallFrame32).
    mov eax, esp
    push eax
    call linux_dispatch32
    add esp, 4

    ; Discard saved eax, restore preserved registers, return via iretd.
    add esp, 4
    pop ebx
    pop ecx
    pop edx
    pop esi
    pop edi
    pop ebp
    iretd

; ---------------------------------------------------------------------------
; Fault-safe 32-bit Ring-3 user-memory access helpers.
; Every function between linux32_uaccess_start and linux32_uaccess_end has
; pushed [edi, esi] on entry, so linux32_uaccess_fault restores them cleanly.
; ---------------------------------------------------------------------------
align 16
global linux_uaccess_copy:function hidden
linux_uaccess_copy:
    ; cdecl: [esp+4]=dst, [esp+8]=src, [esp+12]=len -> i32 (0 = ok, -1 = fault)
    push edi
    push esi
    mov edi, [esp + 12]
    mov esi, [esp + 16]
    mov ecx, [esp + 20]
    cld
global linux32_uaccess_start
linux32_uaccess_start:
    rep movsb
    xor eax, eax
    pop esi
    pop edi
    ret

global linux_uaccess_zero:function hidden
linux_uaccess_zero:
    ; cdecl: [esp+4]=dst, [esp+8]=len -> i32 (0 = ok, -1 = fault)
    push edi
    push esi
    mov edi, [esp + 12]
    mov ecx, [esp + 16]
    xor eax, eax
    cld
    rep stosb
    pop esi
    pop edi
    ret

global linux_uaccess_cstr:function hidden
linux_uaccess_cstr:
    ; cdecl: [esp+4]=dst, [esp+8]=src, [esp+12]=max_len -> isize (len >= 0, -1 = fault)
    push edi
    push esi
    mov edi, [esp + 12]
    mov esi, [esp + 16]
    mov edx, [esp + 20]
    xor eax, eax
.cstr32_loop:
    cmp eax, edx
    je .cstr32_done
    mov cl, [esi + eax]
    mov [edi + eax], cl
    test cl, cl
    jz .cstr32_done
    inc eax
    jmp .cstr32_loop
.cstr32_done:
    pop esi
    pop edi
    ret

global linux32_uaccess_end
linux32_uaccess_end:

global linux32_uaccess_fault
linux32_uaccess_fault:
    mov eax, -1
    pop esi
    pop edi
    ret

global memset:function hidden
memset:
    push edi
    mov edi, [esp + 8]
    mov al, [esp + 12]
    mov ecx, [esp + 16]
    mov edx, edi
    cld
    rep stosb
    mov eax, edx
    pop edi
    ret

global memcpy:function hidden
memcpy:
    push edi
    push esi
    mov edi, [esp + 12]
    mov esi, [esp + 16]
    mov ecx, [esp + 20]
    mov edx, edi
    cld
    rep movsb
    mov eax, edx
    pop esi
    pop edi
    ret
