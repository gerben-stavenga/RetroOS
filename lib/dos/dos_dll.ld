ENTRY(dpmi_vec_table)

PHDRS {
    rx         PT_LOAD FLAGS(5); /* PF_R | PF_X */
    rw         PT_LOAD FLAGS(6); /* PF_R | PF_W */
    pf_stack   PT_LOAD FLAGS(6); /* 16 KiB Ring-3 #PF/port stack */
    irq_stack  PT_LOAD FLAGS(6); /* 16 KiB Ring-3 IRQ stack */
    main_stack PT_LOAD FLAGS(6); /* 32 KiB Ring-3 main DOS.DLL stack */
}

SECTIONS {
    . = 0xBF000000;
    .text.vectors : {
        KEEP(*(.text.vectors))
    } :rx
    . = 0xBF000800;
    .text.fallback : {
        KEEP(*(.text.fallback))
    } :rx
    . = 0xBF000804;
    .text.chain_fallback : {
        KEEP(*(.text.chain_fallback))
    } :rx
    . = 0xBF000808;
    .text.chain_table : {
        KEEP(*(.text.chain_table))
    } :rx
    . = 0xBF000838;
    .text.retf32 : {
        KEEP(*(.text.retf32))
    } :rx
    . = 0xBF000840;
    .text.raw_rm_to_pm : {
        KEEP(*(.text.raw_rm_to_pm))
    } :rx
    . = 0xBF000848;
    .text.rm_call_done : {
        KEEP(*(.text.rm_call_done))
    } :rx
    . = 0xBF000850;
    .text.vm86_entry : {
        KEEP(*(.text.vm86_entry))
    } :rx
    . = 0xBF000858;
    .text.win16_entry : {
        KEEP(*(.text.win16_entry))
    } :rx
    . = 0xBF000860;
    .text.cb_entry : {
        KEEP(*(.text.cb_entry))
    } :rx
    . = 0xBF000868;
    .text.cb_ret : {
        KEEP(*(.text.cb_ret))
    } :rx
    . = 0xBF000870;
    .text.exc_entry : {
        KEEP(*(.text.exc_entry))
    } :rx
    . = 0xBF000878;
    .text.exc_ret_v09 : {
        KEEP(*(.text.exc_ret_v09))
    } :rx
    . = 0xBF000880;
    .text.exc_ret_v10 : {
        KEEP(*(.text.exc_ret_v10))
    } :rx
    . = 0xBF000888;
    .text.boot_entry : {
        KEEP(*(.text.boot_entry))
    } :rx
    . = 0xBF000890;
    .text.entry : {
        KEEP(*(.text.entry))
    } :rx
    . = 0xBF000F00;
    .rodata.header : {
        KEEP(*(.rodata.header))
    } :rx
    . = 0xBF000FD0;
    .text.irq_entry : {
        KEEP(*(.text.irq_entry))
    } :rx
    . = 0xBF000FE0;
    .text.user_pf_entry : {
        KEEP(*(.text.user_pf_entry))
    } :rx
    . = 0xBF000FF0;
    .text.burst_entry : {
        KEEP(*(.text.burst_entry))
    } :rx
    . = 0xBF001000;
    .text : {
        *(.text .text.*)
    } :rx
    .rodata : {
        *(.rodata .rodata.*)
    } :rx

    . = 0xBF800000;
    .bss.legacy (NOLOAD) : {
        /* Reserve legacy fixed slots 0xBF80_0000..0xBF81_D8FF before linker-placed .data/.bss statics. */
        . += 0x1D900;
    } :rw
    .data : {
        *(.data .data.*)
    } :rw
    .bss (NOLOAD) : {
        *(.bss .bss.*)
        *(COMMON)
    } :rw

    . = ALIGN(0x1000) + 0x1000; /* 4 KiB unmapped guard page */
    .stack.pf (NOLOAD) : {
        KEEP(*(.stack.pf))
    } :pf_stack

    . = ALIGN(0x1000) + 0x1000; /* 4 KiB unmapped guard page */
    .stack.irq (NOLOAD) : {
        KEEP(*(.stack.irq))
    } :irq_stack

    . = ALIGN(0x1000) + 0x1000; /* 4 KiB unmapped guard page */
    .stack.main (NOLOAD) : {
        KEEP(*(.stack.main))
    } :main_stack

    /DISCARD/ : {
        *(.comment*)
        *(.note*)
        *(.eh_frame*)
        *(.debug*)
    }
}
