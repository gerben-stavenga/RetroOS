; Combined ELF64 vDSO + Ring-3 Linux syscall runtime entry stubs.
;
; Exports standard Linux vDSO symbols (__vdso_clock_gettime / clock_gettime)
; and the Ring-3 syscall trampoline (linux_syscall64_entry) that receives
; redirected x86-64 SYSCALLs via IPC_VA, dispatches into Rust in Ring-3,
; and returns directly to the user RIP without a second kernel transition.

BITS 64
DEFAULT REL

%define IPC_VA 0xBFFF8000

section .data
align 16
global linux_clock_data
linux_clock_data:
    dq 0        ; +0:  epoch (TSC ticks)
    dq 0        ; +8:  multiplier (0 = RDTSC disabled, fall back to syscall)

align 16
global linux_rt_data
linux_rt_data:
    dd 0        ; +0:  tid (pid)
    dd 0        ; +4:  ppid
    dd 0        ; +8:  uid
    dd 0        ; +12: gid
    dd 0        ; +16: umask
    dd 0        ; +20: reserved
    dq 0        ; +24: reserved

section .text
extern linux_dispatch64

; ---------------------------------------------------------------------------
; Standard Linux x86-64 vDSO clock_gettime (int clk_id, struct timespec *tp)
; ---------------------------------------------------------------------------
align 16
global __vdso_clock_gettime:function
global clock_gettime:function weak
__vdso_clock_gettime:
clock_gettime:
    mov rax, [linux_clock_data + 8]
    test rax, rax
    jz .syscall
    cmp edi, 1                  ; CLOCK_MONOTONIC
    je .fast
    cmp edi, 4                  ; CLOCK_MONOTONIC_RAW
    je .fast
    cmp edi, 6                  ; CLOCK_MONOTONIC_COARSE
    je .fast
    cmp edi, 7                  ; CLOCK_BOOTTIME
    jne .syscall
.fast:
    test rsi, rsi
    jz .syscall
    lfence
    rdtsc
    shl rdx, 32
    or rax, rdx
    sub rax, [linux_clock_data]
    mul qword [linux_clock_data + 8]
    shrd rax, rdx, 32           ; low 64 bits of (cycles * multiplier) >> 32
    xor edx, edx
    mov ecx, 1000000000
    div rcx
    mov r8, rax                 ; seconds
    mov rax, rdx
    xor edx, edx
    mov ecx, 1000000
    div rcx
    imul rax, rcx               ; truncate fractional ns to whole milliseconds
    mov [rsi], r8
    mov [rsi+8], rax
    xor eax, eax
    ret
.syscall:
    mov eax, 228
    syscall
    ret

; ---------------------------------------------------------------------------
; Legacy x86-64 vsyscall Ring-3 trampolines (redirected from 0xffffffffff600000)
; ---------------------------------------------------------------------------
align 16
global linux_vsyscall_gtod:function
linux_vsyscall_gtod:
    mov eax, 96
    syscall
    ret

align 16
global linux_vsyscall_time:function
linux_vsyscall_time:
    mov eax, 201
    syscall
    ret

align 16
global linux_vsyscall_getcpu:function
linux_vsyscall_getcpu:
    mov eax, 309
    syscall
    ret

; ---------------------------------------------------------------------------
; Ring-3 x86-64 SYSCALL entry trampoline.
;
; Kernel wrote the 80-byte SyscallFrame into IPC_VA:
;   [0..8]   nr
;   [8..16]  a0 (rdi)
;   [16..24] a1 (rsi)
;   [24..32] a2 (rdx)
;   [32..40] a3 (r10)
;   [40..48] a4 (r8)
;   [48..56] a5 (r9)
;   [56..64] user_rip
;   [64..72] user_rflags
;   [72..80] user_rsp
; and resumed here with RSP = __linux_rt_stack_top (16-byte aligned).
; All user GPRs except RIP/RSP are still live in the CPU registers.
; ---------------------------------------------------------------------------
align 16
global linux_syscall64_entry
linux_syscall64_entry:
    ; Save all user registers that Linux SYSCALL must preserve.
    ; (x86-64 SYSCALL clobbers RCX and R11, and returns in RAX.)
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    push rdi
    push rsi
    push rdx
    push r8
    push r9
    push r10

    ; Copy the 88-byte SyscallFrame (padded to 96 bytes for 16-byte alignment)
    ; from IPC_VA onto our Ring-3 runtime stack so IPC_VA is immediately free
    ; for int3 os_syscall calls.
    sub rsp, 96
    mov eax, IPC_VA
    mov rcx, [rax + 0]
    mov [rsp + 0], rcx
    mov rcx, [rax + 8]
    mov [rsp + 8], rcx
    mov rcx, [rax + 16]
    mov [rsp + 16], rcx
    mov rcx, [rax + 24]
    mov [rsp + 24], rcx
    mov rcx, [rax + 32]
    mov [rsp + 32], rcx
    mov rcx, [rax + 40]
    mov [rsp + 40], rcx
    mov rcx, [rax + 48]
    mov [rsp + 48], rcx
    mov rcx, [rax + 56]
    mov [rsp + 56], rcx
    mov rcx, [rax + 64]
    mov [rsp + 64], rcx
    mov rcx, [rax + 72]
    mov [rsp + 72], rcx
    mov rcx, [rax + 80]
    mov [rsp + 80], rcx

    ; Stack is 12*8 + 96 = 192 bytes below 16-byte aligned top -> 16-byte aligned!
    mov rdi, rsp
    call linux_dispatch64

    ; Return value is in RAX. Load user_rip -> RCX, user_rflags -> R11.
    mov rcx, [rsp + 56]         ; user_rip
    mov r11, [rsp + 64]         ; user_rflags
    add rsp, 96
    pop r10
    pop r9
    pop r8
    pop rdx
    pop rsi
    pop rdi
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx

    ; Now RSP == __linux_rt_stack_top; our saved frame was at [rsp - 192].
    ; Restore user_rflags via our runtime stack (100% user red-zone safe),
    ; switch back to user_rsp, and jump directly to user_rip!
    push r11
    popfq
    mov rsp, [rsp - 192 + 72]
    jmp rcx

; ---------------------------------------------------------------------------
; Ring-3 x86-64 signal delivery trampoline.
;
; Kernel placed the 952-byte Linux signal frame in IPC_VA[0..952] and metadata:
;   IPC_VA[960..968] = base (target user RSP)
;   IPC_VA[968..976] = handler RIP
;   IPC_VA[976..984] = signal number (rdi)
;   IPC_VA[984..992] = siginfo ptr (rsi)
;   IPC_VA[992..1000] = ucontext ptr (rdx)
; and entered here with RSP = __linux_rt_stack_top.
; Copies the frame to `base` via fault-safe linux_uaccess_copy, then enters
; the signal handler directly. On copy fault, traps via int3 (SYS_LINUX_SIGFAULT=20).
; ---------------------------------------------------------------------------
align 16
global linux_sigdeliver_entry
linux_sigdeliver_entry:
    mov eax, IPC_VA
    mov rdi, [rax + 960]        ; dst = base
    mov rsi, rax                ; src = IPC_VA
    mov edx, 952                ; len = FRAME_SIZE
    call linux_uaccess_copy
    test eax, eax
    jnz .sigfault
    mov eax, IPC_VA
    mov rsp, [rax + 960]        ; user signal RSP = base
    mov r8,  [rax + 968]        ; handler RIP
    mov rdi, [rax + 976]        ; arg0 = signal
    mov rsi, [rax + 984]        ; arg1 = siginfo
    mov rdx, [rax + 992]        ; arg2 = ucontext
    xor eax, eax
    jmp r8
.sigfault:
    mov eax, 20                 ; SYS_LINUX_SIGFAULT
    int3
    ud2

; ---------------------------------------------------------------------------
; Fault-safe Ring-3 user-memory access helpers (Linux extable-style).
; Any #PF with RIP in [linux_uaccess_start, linux_uaccess_end) redirects to
; linux_uaccess_fault, which returns -1 without touching callee-saved regs.
; ---------------------------------------------------------------------------
align 16
global linux_uaccess_start
linux_uaccess_start:

global linux_uaccess_copy:function hidden
linux_uaccess_copy:
    ; (rdi = dst, rsi = src, rdx = len) -> i32 (0 = ok, -1 = fault)
    mov rcx, rdx
    cld
    rep movsb
    xor eax, eax
    ret

global linux_uaccess_zero:function hidden
linux_uaccess_zero:
    ; (rdi = dst, rsi = len) -> i32 (0 = ok, -1 = fault)
    mov rcx, rsi
    xor eax, eax
    cld
    rep stosb
    ret

global linux_uaccess_cstr:function hidden
linux_uaccess_cstr:
    ; (rdi = dst, rsi = src, rdx = max_len) -> isize (len >= 0 = ok, -1 = fault)
    xor eax, eax
.cstr_loop:
    cmp rax, rdx
    je .cstr_done
    mov cl, [rsi + rax]
    mov [rdi + rax], cl
    test cl, cl
    jz .cstr_done
    inc rax
    jmp .cstr_loop
.cstr_done:
    ret

global linux_uaccess_end
linux_uaccess_end:

global linux_uaccess_fault
linux_uaccess_fault:
    mov rax, -1
    ret

global memset:function hidden
memset:
    mov r8, rdi
    mov eax, esi
    mov rcx, rdx
    cld
    rep stosb
    mov rax, r8
    ret

global memcpy:function hidden
memcpy:
    mov r8, rdi
    mov rcx, rdx
    cld
    rep movsb
    mov rax, r8
    ret
