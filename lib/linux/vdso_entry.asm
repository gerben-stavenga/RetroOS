; Combined ELF64 vDSO + Ring-3 Linux syscall runtime entry stubs.
;
; Exports standard Linux vDSO symbols (__vdso_clock_gettime / clock_gettime)
; and the Ring-3 syscall trampoline (linux_syscall64_entry) that receives
; redirected x86-64 SYSCALLs via IPC_VA, dispatches into Rust in Ring-3,
; and returns directly to the user RIP without a second kernel transition.

BITS 64
DEFAULT REL

section .data
align 16
global linux_clock_data
linux_clock_data:
    dq 0        ; +0:  epoch (TSC ticks)
    dq 0        ; +8:  multiplier (0 = RDTSC disabled, fall back to syscall)

align 16
global linux_rt_data
linux_rt_data:
    dq 0        ; +0:  exec_ignored_mask (u64)
    dq 0        ; +8:  exec_sigmask (u64)
    dq 0        ; +16: reserved
    dq 0        ; +24: reserved

section .bss align=4096
global linux_ipc_page:data hidden
linux_ipc_page:
    resb 4096
align 16
global linux_trap_ctx:data hidden
linux_trap_ctx:
    resb 192

section .text
extern __linux_rt_stack_bottom
extern __linux_rt_stack_top
extern linux_dispatch64
extern linux_deliver_events
extern linux_sigtrap_dispatch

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
    lea rax, [rel linux_ipc_page]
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

    ; Single Ring-3 exit-to-app gate: check kernel event_pending flag at IPC page + 4032.
    ; Fast path (99.99%): 0 -> return directly to user RIP without trapping to Ring 0.
    lea rcx, [rel linux_ipc_page]
    cmp dword [rcx + 4032], 0
    jne .check_events
.fast_return:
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

.check_events:
    lea rdi, [linux_trap_ctx]
    mov [rdi + 104], rax        ; rax (syscall return value)
    mov rcx, [rsp + 112]
    mov [rdi + 0], rcx          ; r8
    mov rcx, [rsp + 104]
    mov [rdi + 8], rcx          ; r9
    mov rcx, [rsp + 96]
    mov [rdi + 16], rcx         ; r10
    mov rcx, [rsp + 64]
    mov [rdi + 24], rcx         ; r11 = user_rflags
    mov [rdi + 136], rcx        ; rflags
    mov rcx, [rsp + 168]
    mov [rdi + 32], rcx         ; r12
    mov rcx, [rsp + 160]
    mov [rdi + 40], rcx         ; r13
    mov rcx, [rsp + 152]
    mov [rdi + 48], rcx         ; r14
    mov rcx, [rsp + 144]
    mov [rdi + 56], rcx         ; r15
    mov rcx, [rsp + 136]
    mov [rdi + 64], rcx         ; rdi
    mov rcx, [rsp + 128]
    mov [rdi + 72], rcx         ; rsi
    mov rcx, [rsp + 176]
    mov [rdi + 80], rcx         ; rbp
    mov rcx, [rsp + 184]
    mov [rdi + 88], rcx         ; rbx
    mov rcx, [rsp + 120]
    mov [rdi + 96], rcx         ; rdx
    mov rcx, [rsp + 56]
    mov [rdi + 112], rcx        ; rcx = user_rip
    mov [rdi + 128], rcx        ; rip
    mov rcx, [rsp + 72]
    mov [rdi + 120], rcx        ; rsp
    xor eax, eax
    mov ax, ss
    shl rax, 48
    xor ecx, ecx
    mov cx, cs
    or rax, rcx
    mov [rdi + 144], rax        ; cs_ss
    xor eax, eax
    mov [rdi + 152], rax        ; err_code
    mov [rdi + 160], rax        ; trapno
    mov [rdi + 168], rax        ; addr
    mov [rdi + 176], rax        ; sig = 0, si_code = 0
    mov rcx, [rsp + 80]         ; low 32 = tid, high 32 = pid
    mov [rdi + 184], rcx
    ; Switch to __linux_rt_stack_top so deliver_frame writing rt_sigframe below
    ; user_rsp - 128 never overlaps our own Ring-3 call stack, unless we are
    ; already executing on the private vDSO runtime stack.
    mov rbx, rsp
    lea rax, [__linux_rt_stack_bottom]
    cmp rsp, rax
    jb .switch_rt_stack
    lea rax, [__linux_rt_stack_top]
    cmp rsp, rax
    jbe .on_rt_stack
.switch_rt_stack:
    lea rsp, [__linux_rt_stack_top]
.on_rt_stack:
    call linux_deliver_events
    mov rsp, rbx
    lea rdi, [linux_trap_ctx]
    mov rax, [rdi + 104]        ; restore syscall return value
    jmp .fast_return

; ---------------------------------------------------------------------------
; Ring-3 x86-64 signal/fault trap entry + FP/context helpers.
; ---------------------------------------------------------------------------
align 16
global linux_sigtrap_entry
linux_sigtrap_entry:
    call linux_sigtrap_dispatch
    ud2

align 16
global linux_rt_data_ptr:function hidden
linux_rt_data_ptr:
    lea rax, [linux_rt_data]
    ret

align 16
global linux_trap_ctx_ptr:function hidden
linux_trap_ctx_ptr:
    lea rax, [linux_trap_ctx]
    ret

align 16
global linux_fxsave:function hidden
linux_fxsave:
    fxsave [rdi]
    ret

align 16
global linux_fxrstor:function hidden
linux_fxrstor:
    fxrstor [rdi]
    ret

align 16
global linux_enter_handler:function hidden
linux_enter_handler:
    ; rdi = base (user signal RSP), rsi = handler RIP, rdx = sig, rcx = siginfo, r8 = ucontext
    pushfq
    and qword [rsp], ~0x500     ; clear TF (0x100) and DF (0x400)
    popfq
    mov rsp, rdi
    mov rdi, rdx                ; arg0 = sig
    mov rdx, r8                 ; arg2 = ucontext
    mov r8, rsi                 ; handler RIP
    mov rsi, rcx                ; arg1 = siginfo
    xor eax, eax
    jmp r8

align 16
global linux_restore_context:function hidden
linux_restore_context:
    ; rdi = *mut RestoreContext (16-byte aligned)
    ;   [0..128]   16 GPRs (r8..r15, rdi, rsi, rbp, rbx, rdx, rax, rcx, rsp)
    ;   [128..136] rip
    ;   [136..144] rflags
    ;   [144..656] fx (512 bytes)
    ;   [656..696] iret_frame (rip, cs, rflags, rsp, ss)
    fxrstor [rdi + 144]
    xor eax, eax
    mov ax, ss
    mov [rdi + 656 + 32], rax   ; SS
    mov rax, [rdi + 15*8]
    mov [rdi + 656 + 24], rax   ; RSP
    mov rax, [rdi + 136]
    mov [rdi + 656 + 16], rax   ; RFLAGS
    xor eax, eax
    mov ax, cs
    mov [rdi + 656 + 8], rax    ; CS
    mov rax, [rdi + 128]
    mov [rdi + 656 + 0], rax    ; RIP
    lea rsp, [rdi + 656]
    mov r8,  [rdi + 0*8]
    mov r9,  [rdi + 1*8]
    mov r10, [rdi + 2*8]
    mov r11, [rdi + 3*8]
    mov r12, [rdi + 4*8]
    mov r13, [rdi + 5*8]
    mov r14, [rdi + 6*8]
    mov r15, [rdi + 7*8]
    mov rsi, [rdi + 9*8]
    mov rbp, [rdi + 10*8]
    mov rbx, [rdi + 11*8]
    mov rdx, [rdi + 12*8]
    mov rax, [rdi + 13*8]
    mov rcx, [rdi + 14*8]
    mov rdi, [rdi + 8*8]        ; restore rdi last
    iretq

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
