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
    times (4096 - 0x806) db 0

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
