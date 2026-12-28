; 32-bit Ring-3 Linux runtime entry stubs.
;
; `int 0x80` reaches linux_int80_entry through the trap handler
; (linux32_trap_entry): its gate is DPL 0, so the CPU raises #GP(0x402),
; arch reflects it into the vDSO, and the handler delivers it.

BITS 32

section .clock_page progbits alloc noexec nowrite align=4096
; 16-byte RDTSC clock calibration (epoch, multiplier) patched by the kernel
; at load time so 32-bit clock_gettime stays 100% Ring-3.
global linux32_clock_data
linux32_clock_data:
    dq 0        ; +0:  epoch (TSC ticks)
    dq 0        ; +8:  multiplier (0 = RDTSC disabled, fall back to SYS_LINUX_TIME)
    times (4096 - 16) db 0

%include "arch-abi/ring3/regs_frame.inc"

; The page arch dumps the interrupted `Regs` into on every ring-3 exception
; (`UserTrapConfig::handler32` stack page). 32-bit Linux processes are
; single-threaded, so one page per process suffices.
section .bss align=4096
global linux_ipc_page:data hidden
linux_ipc_page:
    resb 4096
global linux32_regs_page
linux32_regs_page:
    resb 4096

section .text
extern linux_dispatch32

%define SYS_LINUX_TRAP  62
%define INT80_GP_ERR    (0x80 * 8 + 2)
%define CLEAR_ENTRY_FLAGS ((1 << 8) | (1 << 14) | (1 << 16)) ; TF | NT | RF

; ---------------------------------------------------------------------------
; Ring-3 exception handler (`UserTrapConfig::handler32` entry).
;
; Arch enters with flat USER_CS/USER_DS, ESP pointing at the `Regs` dump of
; the interrupted context, and EAX = vector. Everything is ESP-relative: the
; vDSO is position-independent.
;
;   #GP(0x80 * 8 + 2)  `int 0x80`: every gate but 3 is DPL 0. Deliver it as
;                      the trap gate would, into linux_int80_entry.
;   #PF in uaccess     resume at linux32_uaccess_fault (returns -1).
;   anything else      forward the dump to the kernel (SYS_LINUX_TRAP).
; ---------------------------------------------------------------------------
align 16
global linux32_trap_entry
linux32_trap_entry:
    cld
    call .pc
.pc:
    pop edx
    cmp eax, 13
    jne .not_int80
    cmp dword [esp + REGS_ERR_CODE], INT80_GP_ERR
    je .int80
.not_int80:
    cmp eax, 14
    jne .forward
    lea ebx, [edx + (linux32_uaccess_start - .pc)]
    mov ecx, [esp + REGS_RIP]
    sub ecx, ebx
    cmp ecx, linux32_uaccess_end - linux32_uaccess_start
    jae .forward
    lea ecx, [edx + (linux32_uaccess_fault - .pc)]
    mov [esp + REGS_RIP], ecx
    jmp .resume

.int80:
    ; Push [EIP after `int 0x80`, CS, EFLAGS] on the user stack.
    mov ebx, [esp + REGS_RSP]
    sub ebx, 12
    mov ecx, [esp + REGS_RIP]
    add ecx, 2
    mov [ebx], ecx
    mov ecx, [esp + REGS_CS]
    mov [ebx + 4], ecx
    mov ecx, [esp + REGS_RFLAGS]
    mov [ebx + 8], ecx
    mov [esp + REGS_RSP], ebx
    lea ecx, [edx + (linux_int80_entry - .pc)]
    mov [esp + REGS_RIP], ecx
    and dword [esp + REGS_RFLAGS], ~CLEAR_ENTRY_FLAGS

.resume:
    ; Resume the dumped context: an IRETD frame below its ESP, every GPR
    ; and segment register from the dump.
    mov ebx, [esp + REGS_RSP]
    sub ebx, 12
    mov ecx, [esp + REGS_RIP]
    mov [ebx], ecx
    mov ecx, [esp + REGS_CS]
    mov [ebx + 4], ecx
    mov ecx, [esp + REGS_RFLAGS]
    mov [ebx + 8], ecx
    mov [esp - 8], ebx
    mov ecx, [esp + REGS_SS]
    mov [esp - 4], cx
    mov es, [esp + REGS_ES]
    mov fs, [esp + REGS_FS]
    mov gs, [esp + REGS_GS]
    mov eax, [esp + REGS_RAX]
    mov ebx, [esp + REGS_RBX]
    mov ecx, [esp + REGS_RCX]
    mov edx, [esp + REGS_RDX]
    mov esi, [esp + REGS_RSI]
    mov edi, [esp + REGS_RDI]
    mov ebp, [esp + REGS_RBP]
    mov ds, [ss:esp + REGS_DS]
    lss esp, [ss:esp - 8]
    iretd

.forward:
    ; The kernel finishes it: copy the dump to the IPC page and call in.
    mov esi, esp
    lea edi, [edx + (linux_ipc_page - .pc)]
    mov ecx, REGS_SIZE / 4
    rep movsd
    mov eax, SYS_LINUX_TRAP
    int3
    ud2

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
