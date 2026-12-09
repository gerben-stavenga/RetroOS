; Arch ring-3 trap code (32-bit, flat user code), placed at
; arch_abi::landing::USER_TRAPS_VA. Assembled with `nasm -f bin`; landing.rs
; embeds the bytes and checks the addresses below against its layout. Two
; entries at fixed offsets:
;
; +0x00 exc_dispatch: ring 0 recorded a client exception in G (with the
;   vector in eax) and resumed here. Switches to EXC_STACK (0: stay on the
;   arch stack) and jumps to the process's exception table entry, leaving the
;   vector in eax for the default UNHANDLED_VA stub.
;
; +0x40 gp: ring 0 recorded a client #GP in G and resumed here.
;
; The handler never touches the client stack. Ring 0 resumed them with
; DS = ES = FS = GS = SS = USER_DS on the arch stack (ARCH_STACK_VA page).
;
; gp:
; * In strict mode (virtual IOPL 1) with TF clear, an unprefixed CLI/STI
;   changes VIF in the VCPU word and resumes the client straight from G:
;   EFLAGS via popfd, SS:ESP via lss, CS:EIP via a far jump through the
;   RESUME slot (the arch stack page's first 6 bytes). An STI that finds VIP
;   set resumes on the STI itself, so it re-executes with VIF and VIP both set
;   and ring 0 delivers the pending interrupt.
; * Anything else, and every #GP from VM86, while TF is set or in a
;   learning mode, continues at the process's exception-13 table entry, on
;   the stack the process registered in EXC_STACK (0: stay on the arch
;   stack), with flat segments and G still describing the client.
;
; The opcode is read through the interrupted CS, so the code segment must be
; readable (DPMI code segments are).

bits 32

G         equ 0xBFFFA020              ; landing::GP_RECORD_VA
VCPU      equ 0xBFFFE000              ; landing::VCPU_VA
EXC_STACK equ 0xBFFFBF04              ; landing::EXC_STACK_VA
GP_PASS   equ 0xBFFFBF08              ; landing::GP_PASSTHROUGH_VA
TABLE_EXC equ 0xBFFFB000 + 256*4      ; landing::entry_va(exception_entry(0))
RESUME    equ 0xBFFF9000              ; landing::RESUME_VA
VIF       equ 1 << 19
VIP       equ 1 << 20
TF        equ 1 << 8
VM        equ 1 << 17

; Offsets in G (landing::GpRecord).
G_EIP equ 0
G_CS  equ 4
G_FL  equ 8
G_ESP equ 12                          ; followed by G_SS: an lss operand
G_DS  equ 20
G_ES  equ 24
G_FS  equ 28
G_GS  equ 32
G_EAX equ 36
G_EBX equ 40
G_ECX equ 44
G_EDX equ 48
G_ESI equ 52
G_EDI equ 56
G_EBP equ 60

org 0xBFFFC700                        ; landing::USER_TRAPS_VA

exc_dispatch:                         ; landing::EXC_DISPATCH_VA
    mov edx, [EXC_STACK]
    test edx, edx
    jz .go
    mov esp, edx
.go:
    jmp [TABLE_EXC + eax*4]

    times 0x40 - ($ - $$) db 0xCC
gp:                                   ; landing::GP_HANDLER_VA
    cmp dword [GP_PASS], 0
    jne .pass                         ; personality wants CLI/STI (learning/step mode)
    mov eax, [G + G_FL]
    test eax, TF | VM
    jnz .pass                         ; VM86 or stepping: the personality's
    mov esi, [G + G_EIP]
    mov eax, [G + G_CS]
    mov es, ax
    mov al, [es:esi]                  ; opcode through the client CS
    push ds
    pop es
    xor ecx, ecx                      ; instruction length to skip
    cmp al, 0xFA
    je .cli
    cmp al, 0xFB
    je .sti
.pass:
    mov eax, 13
    jmp exc_dispatch

.sti:
    mov eax, [VCPU]
    or dword [VCPU], VIF
    test eax, VIP
    jnz .resume                       ; pending: re-execute the STI
    inc ecx
    jmp .resume
.cli:
    and dword [VCPU], ~VIF
    inc ecx

.resume:
    mov eax, [G + G_EIP]
    add eax, ecx
    mov [RESUME], eax
    mov eax, [G + G_CS]
    mov [RESUME + 4], ax
    push dword [G + G_FL]
    mov eax, [G + G_EAX]
    mov ebx, [G + G_EBX]
    mov ecx, [G + G_ECX]
    mov edx, [G + G_EDX]
    mov esi, [G + G_ESI]
    mov edi, [G + G_EDI]
    mov ebp, [G + G_EBP]
    mov es, [G + G_ES]
    mov fs, [G + G_FS]
    mov gs, [G + G_GS]
    popfd                             ; nothing below changes flags
    lss esp, [G + G_ESP]
    mov ds, [cs:G + G_DS]
    jmp far [cs:RESUME]
