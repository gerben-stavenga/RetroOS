; VGA DAC block services must use the PM client's ES selector, not an RM paragraph.
bits 16
org 100h
    push cs
    pop ds
    mov ax, 13h
    int 10h
    mov ax, 1687h
    int 2fh
    test ax, ax
    jnz fail
    mov [entry], di
    mov [entry+2], es
    push cs
    pop es
    mov bx, 1000h
    mov ah, 4ah
    int 21h
    jc fail
    test si, si
    jz .enter
    mov bx, si
    mov ah, 48h
    int 21h
    jc fail
    mov es, ax
.enter:
    xor ax, ax                 ; 16-bit DPMI client (like Jazz)
    call far [entry]
    jc fail
    push ds
    pop es
    mov ax, 1012h
    mov bx, 12h
    mov cx, 1
    mov dx, rgb
    int 10h
    ; Read the actual DAC, rather than a second BIOS call that could use the
    ; same incorrect pointer translation and mask the regression.
    mov dx, 3c7h
    mov al, 12h
    out dx, al
    mov dx, 3c9h
    in al, dx
    cmp al, 7
    jne fail
    in al, dx
    cmp al, 23
    jne fail
    in al, dx
    cmp al, 41
    jne fail
    ; Read back through the BIOS into a protected-mode buffer.
    mov ax, 1017h
    mov bx, 12h
    mov cx, 1
    mov dx, got
    int 10h
    cmp word [got], 1707h
    jne fail
    cmp byte [got+2], 41
    jne fail
    ; A saved default PM handler must also preserve ES when called directly.
    mov ax, 0204h
    mov bx, 10h
    int 31h
    jc fail
    mov [original], dx
    mov [original+2], cx
    mov ax, 1012h
    mov bx, 13h
    mov cx, 1
    mov dx, rgb
    pushf
    call far [original]
    mov dx, 3c7h
    mov al, 13h
    out dx, al
    mov dx, 3c9h
    in al, dx
    cmp al, 7
    jne fail
    in al, dx
    cmp al, 23
    jne fail
    in al, dx
    cmp al, 41
    jne fail
    mov ax, 3
    int 10h
    mov dx, success
    mov ah, 9
    int 21h
    mov ax, 4c00h
    int 21h
fail:
    mov dx, failure
    mov ah, 9
    int 21h
    mov ax, 4c01h
    int 21h
entry dw 0,0
original dw 0,0
rgb db 7,23,41
got db 0,0,0
success db 'VGA-PM-PALETTE PASS',13,10,'$'
failure db 'VGA-PM-PALETTE FAIL',13,10,'$'
