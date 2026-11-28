ENTRY(rm_retf16)

SECTIONS {
    . = 0xB800;
    .text.retf16 : {
        KEEP(*(.text.retf16))
    }
    . = 0xB804;
    .text.toggle_vm86 : {
        KEEP(*(.text.toggle_vm86))
    }
    . = 0xB808;
    .text.raw_pm_to_rm : {
        KEEP(*(.text.raw_pm_to_rm))
    }
    . = 0xB840;
    .text.raw_rm_to_pm : {
        KEEP(*(.text.raw_rm_to_pm))
    }
    . = 0xB880;
    .text.rm_call : {
        KEEP(*(.text.rm_call))
    }
    /DISCARD/ : {
        *(.comment*)
        *(.note*)
        *(.eh_frame*)
        *(.debug*)
        *(.bss .bss.*)
        *(.data .data.*)
        *(.rodata .rodata.*)
    }
}
