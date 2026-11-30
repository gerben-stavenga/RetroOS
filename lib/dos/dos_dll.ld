ENTRY(dpmi_vec_table)

SECTIONS {
    . = 0xBF000000;
    .text.vectors : {
        KEEP(*(.text.vectors))
    }
    . = 0xBF000800;
    .text.fallback : {
        KEEP(*(.text.fallback))
    }
    . = 0xBF000804;
    .text.chain_fallback : {
        KEEP(*(.text.chain_fallback))
    }
    . = 0xBF000808;
    .text.chain_table : {
        KEEP(*(.text.chain_table))
    }
    . = 0xBF000838;
    .text.retf32 : {
        KEEP(*(.text.retf32))
    }
    . = 0xBF000840;
    .text.raw_rm_to_pm : {
        KEEP(*(.text.raw_rm_to_pm))
    }
    . = 0xBF000848;
    .text.rm_call_done : {
        KEEP(*(.text.rm_call_done))
    }
    . = 0xBF000850;
    .text.vm86_entry : {
        KEEP(*(.text.vm86_entry))
    }
    . = 0xBF000858;
    .text.win16_entry : {
        KEEP(*(.text.win16_entry))
    }
    . = 0xBF000860;
    .text.cb_entry : {
        KEEP(*(.text.cb_entry))
    }
    . = 0xBF000868;
    .text.cb_ret : {
        KEEP(*(.text.cb_ret))
    }
    . = 0xBF000870;
    .text.exc_entry : {
        KEEP(*(.text.exc_entry))
    }
    . = 0xBF000878;
    .text.exc_ret_v09 : {
        KEEP(*(.text.exc_ret_v09))
    }
    . = 0xBF000880;
    .text.exc_ret_v10 : {
        KEEP(*(.text.exc_ret_v10))
    }
    . = 0xBF000888;
    .text.boot_entry : {
        KEEP(*(.text.boot_entry))
    }
    . = 0xBF000890;
    .text.entry : {
        KEEP(*(.text.entry))
    }
    . = 0xBF000FD0;
    .text.irq_entry : {
        KEEP(*(.text.irq_entry))
    }
    . = 0xBF000FE0;
    .text.user_pf_entry : {
        KEEP(*(.text.user_pf_entry))
    }
    . = 0xBF000FF0;
    .text.burst_entry : {
        KEEP(*(.text.burst_entry))
    }
    . = 0xBF001000;
    .text : {
        *(.text .text.*)
    }
    .rodata : {
        *(.rodata .rodata.*)
    }
    /DISCARD/ : {
        *(.comment*)
        *(.note*)
        *(.eh_frame*)
        *(.debug*)
        *(.bss .bss.*)
        *(.data .data.*)
    }
}
