; The one page arch writes in a ring-3 runtime ("libOS") that installs a
; handler: link this object and hand `arch_regs_page` to
; `UserTrapConfig::handler32` as the stack page.
;
; On every reflected ring-3 event arch writes the interrupted `Regs` at
; `arch_regs_page + 4096 - REGS_FRAME_STACK_SIZE` (= ARCH_REGS_FRAME), sets
; ESP there, EAX = vector, flat USER_CS/USER_DS, and jumps to the handler.
; The page is page-aligned and page-sized by construction, so the dump is a
; single page: at most one guest page fault.
;
; Layout constants come from `regs_frame.inc`, generated from `arch_abi::Regs`.

bits 32

%include "arch-abi/ring3/regs_frame.inc"

global _arch_ipc_page
global _arch_regs_page
global _arch_regs_resume32

section .bss align=4096
_arch_ipc_page:
    resb 4096
_arch_regs_page:
    resb 4096

%define ARCH_REGS_FRAME (_arch_regs_page + 4096 - REGS_FRAME_STACK_SIZE)
; Far pointers the exit builds below the frame (the bottom of the page is
; handler stack, unused once the handler resumes).
%define RESUME_JMP  (_arch_regs_page + 0)     ; m16:32 cs:eip
%define RESUME_LSS  (_arch_regs_page + 8)     ; m16:32 ss:esp

section .text

; Resume the protected-mode (non-VM86) context in the frame, exactly as
; written: every GPR, segment register, EFLAGS, SS:ESP and CS:EIP. Called by
; the handler with flat DS/SS on the regs page; never returns.
_arch_regs_resume32:
    mov eax, dword [ARCH_REGS_FRAME + REGS_RSP]
    mov dword [RESUME_LSS], eax
    mov eax, dword [ARCH_REGS_FRAME + REGS_SS]
    mov word [RESUME_LSS + 4], ax
    mov eax, dword [ARCH_REGS_FRAME + REGS_RIP]
    mov dword [RESUME_JMP], eax
    mov eax, dword [ARCH_REGS_FRAME + REGS_CS]
    mov word [RESUME_JMP + 4], ax
    push dword [ARCH_REGS_FRAME + REGS_RFLAGS]
    mov eax, dword [ARCH_REGS_FRAME + REGS_RAX]
    mov ebx, dword [ARCH_REGS_FRAME + REGS_RBX]
    mov ecx, dword [ARCH_REGS_FRAME + REGS_RCX]
    mov edx, dword [ARCH_REGS_FRAME + REGS_RDX]
    mov esi, dword [ARCH_REGS_FRAME + REGS_RSI]
    mov edi, dword [ARCH_REGS_FRAME + REGS_RDI]
    mov ebp, dword [ARCH_REGS_FRAME + REGS_RBP]
    mov es, word [ARCH_REGS_FRAME + REGS_ES]
    mov fs, word [ARCH_REGS_FRAME + REGS_FS]
    mov gs, word [ARCH_REGS_FRAME + REGS_GS]
    popfd
    lss esp, [RESUME_LSS]
    mov ds, word [cs:ARCH_REGS_FRAME + REGS_DS]
    jmp far [cs:RESUME_JMP]
